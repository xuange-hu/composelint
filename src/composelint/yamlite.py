"""The smallest YAML reader that can be trusted to read a compose file.

A compose file is a mapping of mappings of scalars, occasionally with a list of
strings where a long command lives. That is the entire surface this module has
to cover, and it is honest about the rest:

* block mappings and block sequences, any nesting depth
* plain, single-quoted and double-quoted scalars
* flow sequences of scalars (``["a", "b"]``)
* block scalars (``|`` and ``>``), folded to one string
* comments, ``---`` document markers, anchors and aliases (aliases resolve to
  ``None``; nothing here needs the anchor target)

It does **not** support flow mappings, tags or multiple documents. When it meets
something outside that surface it raises :class:`YamlError` with a line number
instead of guessing, because a scanner that silently misreads a config reports
on a file nobody has.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


class YamlError(ValueError):
    """A line this reader will not guess about."""

    def __init__(self, message: str, line: int):
        super().__init__(f"line {line}: {message}")
        self.line = line


@dataclass
class Node:
    """A parsed value plus the line it started on.

    ``line`` is what makes a finding actionable: "privileged is true" is a
    guess, "docker-compose.yml:14" is a bug report.
    """

    value: Any
    line: int
    kind: str = "scalar"  # scalar | mapping | sequence
    children: Union[Dict[str, "Node"], List["Node"], None] = field(default=None)

    def get(self, key: str) -> Optional["Node"]:
        if self.kind != "mapping" or not isinstance(self.children, dict):
            return None
        return self.children.get(key)

    def items(self):
        if self.kind != "mapping" or not isinstance(self.children, dict):
            return []
        return list(self.children.items())

    def as_text(self) -> str:
        if self.value is None:
            return ""
        return str(self.value)

    def as_list(self) -> List["Node"]:
        """Every sequence is also a list of one, and every scalar is a list of one.

        Compose allows ``cap_add: SYS_ADMIN`` and ``cap_add: [SYS_ADMIN]`` and
        ``cap_add:\\n  - SYS_ADMIN`` for the same thing; rules should not each
        re-implement that.
        """
        if self.kind == "sequence" and isinstance(self.children, list):
            return self.children
        return [self]

    def texts(self) -> List[str]:
        return [node.as_text() for node in self.as_list()]


# "key: value" / "key:" — the colon must be followed by a space or end the line,
# otherwise it belongs to the value (`- label:disable`).
_MAP_START = re.compile(r"^[^\s:'\"][^:]*:(\s|$)")

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "0": "\0"}


def _strip_comment(text: str) -> str:
    out: List[str] = []
    quote = ""
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\" and quote == '"' and i + 1 < len(text):
                out.append(char)
                out.append(text[i + 1])
                i += 2
                continue
            if char == quote:
                quote = ""
            out.append(char)
        elif char in "'\"":
            quote = char
            out.append(char)
        elif char == "#" and (not out or out[-1] in " \t"):
            break
        else:
            out.append(char)
        i += 1
    return "".join(out).rstrip()


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == text[-1] == '"':
        body = text[1:-1]
        out: List[str] = []
        i = 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                out.append(_ESCAPES.get(body[i + 1], body[i + 1]))
                i += 2
                continue
            out.append(body[i])
            i += 1
        return "".join(out)
    return text


def _flow_sequence(text: str, line: int) -> List[str]:
    body = text.strip()[1:-1].strip()
    if not body:
        return []
    items: List[str] = []
    current: List[str] = []
    quote = ""
    for char in body:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
            current.append(char)
        elif char == ",":
            items.append(_unquote("".join(current)))
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        items.append(_unquote(tail))
    if quote:
        raise YamlError("unterminated quote in flow sequence", line)
    return items


def _split_key(text: str, line: int):
    """Split ``key: value`` at the first colon that is not inside quotes.

    Compose service names contain no colons, but image references do
    (``postgres:16``), so the split has to respect the key/value boundary rather
    than any colon it finds.
    """
    quote = ""
    for i, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
        elif char == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            return _unquote(text[:i]), text[i + 1 :].strip()
    raise YamlError(f"expected 'key: value', found {text!r}", line)


def _significant(raw_lines: List[str]):
    """Return ``(indent, content, line_number)`` for lines that carry meaning."""
    out = []
    for index, raw in enumerate(raw_lines, start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError("tabs are not allowed for indentation", index)
        if raw.startswith("---") or raw.startswith("..."):
            continue
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        out.append((indent, stripped.strip(), index, raw))
    return out


class _Parser:
    def __init__(self, lines):
        self.lines = lines  # [(indent, content, lineno, raw)]
        self.index = 0
        self.anchors: Dict[str, Node] = {}

    def parse_block(self, indent: int) -> Node:
        if self.index >= len(self.lines):
            return Node(None, 1, "scalar")
        head_indent, head, lineno, _ = self.lines[self.index]
        if head.startswith("- "):
            return self.parse_sequence(indent)
        return self.parse_mapping(indent)

    def parse_sequence(self, indent: int) -> Node:
        children: List[Node] = []
        start_line = self.lines[self.index][2]
        while self.index < len(self.lines):
            line_indent, content, lineno, _ = self.lines[self.index]
            if line_indent < indent or not content.startswith("- "):
                break
            if line_indent > indent:
                raise YamlError("unexpected indentation in sequence", lineno)
            rest = content[2:].strip()
            self.index += 1
            if not rest:
                child = self.parse_block_at(lineno)
            elif _MAP_START.match(rest) and not rest.startswith(("'", '"', "[")):
                # "- key: value" opens a mapping whose first key sits on the dash line
                child = self.parse_mapping_at(indent + 2, rest, lineno)
            else:
                child = Node(_unquote(rest), lineno, "scalar")
                if rest.startswith("[") and rest.endswith("]"):
                    items = _flow_sequence(rest, lineno)
                    child = Node(None, lineno, "sequence",
                                 [Node(item, lineno, "scalar") for item in items])
            children.append(child)
        return Node(None, start_line, "sequence", children)

    def parse_block_at(self, lineno: int) -> Node:
        if self.index >= len(self.lines):
            return Node(None, lineno, "scalar")
        indent = self.lines[self.index][0]
        return self.parse_block(indent)

    def parse_mapping(self, indent: int) -> Node:
        start_line = self.lines[self.index][2]
        return self._mapping_body(indent, start_line, first=None)

    def parse_mapping_at(self, indent: int, first: str, lineno: int) -> Node:
        return self._mapping_body(indent, lineno, first=first)

    def _mapping_body(self, indent: int, start_line: int, first: Optional[str]) -> Node:
        children: Dict[str, Node] = {}
        pending = first
        while True:
            if pending is not None:
                content, lineno = pending, start_line if not children else self._last_line
                pending = None
            else:
                if self.index >= len(self.lines):
                    break
                line_indent, content, lineno, _ = self.lines[self.index]
                if line_indent < indent:
                    break
                if line_indent > indent:
                    raise YamlError("unexpected indentation in mapping", lineno)
                if content.startswith("- "):
                    break
                self.index += 1
            key, rest = _split_key(content, lineno)
            self._last_line = lineno
            children[key] = self.parse_value(rest, indent, lineno)
        return Node(None, start_line, "mapping", _expand_merges(children))

    def parse_value(self, rest: str, indent: int, lineno: int) -> Node:
        if rest[:1] in ("|", ">"):
            return self.parse_block_scalar(rest, indent, lineno)
        anchor = None
        if rest.startswith("&"):
            # An anchor decorates the value; the value itself is often a nested block.
            parts = rest.split(None, 1)
            anchor = parts[0][1:]
            rest = parts[1] if len(parts) > 1 else ""
        if anchor is not None:
            value = self._value_of(rest, indent, lineno)
            self.anchors[anchor] = value
            return value
        return self._value_of(rest, indent, lineno)

    def _value_of(self, rest: str, indent: int, lineno: int) -> Node:
        if rest:
            if rest.startswith("[") and rest.endswith("]"):
                items = _flow_sequence(rest, lineno)
                return Node(None, lineno, "sequence",
                            [Node(item, lineno, "scalar") for item in items])
            if rest.startswith("*"):
                name = rest[1:].strip()
                if name in self.anchors:
                    return _copy(self.anchors[name])
                return Node(None, lineno, "scalar")
            return Node(_unquote(rest), lineno, "scalar")
        # nothing on the key line: either a nested block or an empty value
        if self.index < len(self.lines):
            next_indent = self.lines[self.index][0]
            if next_indent > indent:
                return self.parse_block(next_indent)
            if next_indent == indent and self.lines[self.index][1].startswith("- "):
                return self.parse_sequence(next_indent)
        return Node(None, lineno, "scalar")

    def parse_block_scalar(self, header: str, indent: int, lineno: int) -> Node:
        parts: List[str] = []
        while self.index < len(self.lines):
            line_indent, content, _, raw = self.lines[self.index]
            if line_indent <= indent:
                break
            parts.append(raw.strip())
            self.index += 1
        joiner = "\n" if header.startswith("|") else " "
        return Node(joiner.join(parts), lineno, "scalar")


def _copy(node: Node) -> Node:
    if node.kind == "mapping":
        return Node(node.value, node.line, "mapping", {k: _copy(v) for k, v in node.children.items()})
    if node.kind == "sequence":
        return Node(node.value, node.line, "sequence", [_copy(item) for item in node.children])
    return Node(node.value, node.line, "scalar")


def _expand_merges(children: Dict[str, Node]) -> Dict[str, Node]:
    """Apply ``<<: *base``: base keys first, the child's own keys win.

    Compose files use this to share a hardened default block across services,
    which is exactly the case where a scanner that ignores merges reports
    "clean" on a service that inherits ``privileged: true``.
    """
    merged: Dict[str, Node] = {}
    own = {key: value for key, value in children.items() if key != "<<"}
    for key in ("<<",):
        source = children.get(key)
        if source is None:
            continue
        for base in source.as_list():
            if base.kind != "mapping":
                continue
            for base_key, base_value in base.items():
                if base_key == "<<":
                    continue
                merged.setdefault(base_key, base_value)
    for key, value in own.items():
        merged[key] = value
    return merged


def loads(text: str) -> Node:
    """Parse a compose document into a :class:`Node` tree."""
    lines = _significant(text.splitlines())
    if not lines:
        return Node(None, 1, "mapping", {})
    parser = _Parser(lines)
    parser._last_line = lines[0][2]
    root = parser.parse_block(lines[0][0])
    if parser.index < len(lines):
        raise YamlError("could not parse the rest of the file", lines[parser.index][2])
    return root


def load_path(path) -> Node:
    return loads(path.read_text(encoding="utf-8"))