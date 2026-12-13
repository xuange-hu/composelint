"""Turn a parsed compose document into the two things rules need.

A rule never touches the tree directly. It gets a :class:`Service` and asks
questions in the same vocabulary a person reads in the file: capabilities,
published ports, mounts, environment entries, each carrying the line it came
from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .yamlite import Node

# Compose v2 ignores `version:`, v1 required it. Either way it is not a finding.
_TOP_LEVEL_IGNORED = {"version", "name"}


@dataclass
class Mount:
    raw: str
    source: str
    target: str
    line: int

    @property
    def is_bind(self) -> bool:
        return self.source.startswith(("/", ".", "~"))


@dataclass
class Port:
    raw: str
    host_ip: str
    published: Optional[int]
    target: Optional[int]
    line: int

    @property
    def public(self) -> bool:
        return self.host_ip in ("", "0.0.0.0", "::", "[::]")


@dataclass
class EnvEntry:
    key: str
    value: str
    line: int

    @property
    def has_value(self) -> bool:
        return bool(self.value)


@dataclass
class Service:
    name: str
    node: Node
    mounts: List[Mount] = field(default_factory=list)
    ports: List[Port] = field(default_factory=list)
    environment: List[EnvEntry] = field(default_factory=list)
    capabilities: List["Node"] = field(default_factory=list)
    security_opt: List[str] = field(default_factory=list)
    devices: List[str] = field(default_factory=list)

    # --- scalar accessors -------------------------------------------------

    def text(self, key: str) -> str:
        node = self.node.get(key)
        return node.as_text() if node is not None else ""

    def line_of(self, key: str) -> int:
        node = self.node.get(key)
        return node.line if node is not None else self.node.line

    def flag(self, key: str) -> bool:
        node = self.node.get(key)
        if node is None:
            return False
        return node.as_text().strip().lower() in ("true", "yes", "on", "1")

    def present(self, key: str) -> bool:
        return self.node.get(key) is not None

    @property
    def image(self) -> str:
        return self.text("image")

    @property
    def user(self) -> str:
        return self.text("user").strip()

    @property
    def network_mode(self) -> str:
        return self.text("network_mode").strip()


@dataclass
class Compose:
    path: Path
    root: Node
    services: Dict[str, Service] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.path.name


def _mount(text: str, line: int) -> Mount:
    parts = text.split(":")
    if len(parts) == 1:
        return Mount(text, "", parts[0], line)
    source, target = parts[0], parts[1]
    return Mount(text, source, target, line)


def _port(text: str, line: int) -> Port:
    body = text.split("/")[0]
    chunks = body.rsplit(":", 2)
    host_ip = ""
    published = target = None
    if len(chunks) == 3:
        host_ip, pub, tgt = chunks
        published = _int(pub)
        target = _int(tgt)
    elif len(chunks) == 2:
        published = _int(chunks[0])
        target = _int(chunks[1])
    elif len(chunks) == 1:
        target = _int(chunks[0])
    return Port(text, host_ip, published, target, line)


def _int(text: str) -> Optional[int]:
    text = text.strip().strip('"')
    try:
        return int(text)
    except ValueError:
        return None


def _environment(node: Node) -> List[EnvEntry]:
    entries: List[EnvEntry] = []
    if node.kind == "mapping":
        for key, child in node.items():
            entries.append(EnvEntry(key, child.as_text(), child.line))
        return entries
    for child in node.as_list():
        text = child.as_text()
        if "=" in text:
            key, _, value = text.partition("=")
            entries.append(EnvEntry(key.strip(), value, child.line))
        elif text:
            entries.append(EnvEntry(text.strip(), "", child.line))
    return entries


def _service(name: str, node: Node) -> Service:
    service = Service(name=name, node=node)
    volumes = node.get("volumes")
    if volumes is not None:
        for child in volumes.as_list():
            service.mounts.append(_mount(child.as_text(), child.line))
    ports = node.get("ports")
    if ports is not None:
        for child in ports.as_list():
            service.ports.append(_port(child.as_text(), child.line))
    environment = node.get("environment")
    if environment is not None:
        service.environment = _environment(environment)
    for key, bucket in (("cap_add", service.capabilities), ("security_opt", service.security_opt),
                        ("devices", service.devices)):
        child = node.get(key)
        if child is not None:
            if key == "cap_add":
                bucket.extend(child.as_list())
            else:
                bucket.extend(item.as_text() for item in child.as_list())
    return service


def _merge_nodes(base: Node, child: Node) -> Node:
    """Child wins, field by field. Lines stay with the node they came from."""
    if base is None or base.kind != "mapping" or child.kind != "mapping":
        return child
    children = dict(base.children)
    for key, value in child.items():
        if key == "extends":
            continue
        children[key] = value
    return Node(child.value, child.line, "mapping", children)


class _Resolver:
    """Resolve `extends:` — same file or `file:` reference, recursively.

    A service that inherits `privileged: true` from its parent is privileged;
    refusing to say so is the one failure mode a config scanner cannot have.
    """

    def __init__(self):
        self.raw: Dict[Path, Dict[str, Node]] = {}

    def services(self, path: Path) -> Dict[str, Node]:
        from .yamlite import load_path

        key = path.resolve()
        if key not in self.raw:
            root = load_path(path)
            services = root.get("services")
            self.raw[key] = (
                {name: node for name, node in services.items()}
                if services is not None and services.kind == "mapping"
                else {}
            )
        return self.raw[key]

    def resolve(self, path: Path, name: str, stack: tuple = ()) -> Node:
        key = (path.resolve(), name)
        if key in stack:
            raise ValueError(f"extends cycle: {' -> '.join(item[1] for item in stack + (key,))}")
        node = self.services(path)[name]
        extends = node.get("extends") if node.kind == "mapping" else None
        if extends is None:
            return node
        if extends.kind == "mapping":
            service = extends.get("service")
            target_name = service.as_text() if service is not None else ""
            target_file = extends.get("file")
            target = (path.parent / target_file.as_text()) if target_file is not None else path
        else:
            target_name = extends.as_text()
            target = path
        if not target_name:
            return node
        if not target.exists():
            raise ValueError(f"{path.name}: extends refers to {target.name}, which does not exist")
        base = self.resolve(target, target_name, stack + (key,))
        return _merge_nodes(base, node)


def load(path: Path, resolver: "_Resolver | None" = None) -> Compose:
    root = _root(path)
    resolver = resolver or _Resolver()
    compose = Compose(path=path, root=root)
    for name in resolver.services(path):
        compose.services[name] = _service(name, resolver.resolve(path, name))
    return compose


def _root(path: Path) -> Node:
    from .yamlite import load_path

    return load_path(path)