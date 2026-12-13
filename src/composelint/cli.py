"""Command line."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __about__, report
from .model import load
from .rules import LEVEL_RANK, RULE_ORDER, RULES, scan

DISCOVERY = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def find_files(targets):
    found = []
    for target in targets:
        path = Path(target)
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            for candidate in sorted(path.rglob("*.y*ml")):
                name = candidate.name
                if candidate.is_file() and (
                    name in DISCOVERY
                    or (name.startswith("docker-compose") and name.endswith((".yml", ".yaml")))
                    or (name.startswith("compose") and name.endswith((".yml", ".yaml")))
                ):
                    found.append(candidate)
    return found


def _relativize(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="composelint",
        description="Audit docker-compose files for the settings that end containment.",
    )
    parser.add_argument("--version", action="version", version=f"composelint {__about__.__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser("scan", help="scan compose files")
    scan_cmd.add_argument("targets", nargs="*", default=["."], help="files or directories")
    scan_cmd.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan_cmd.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default="error")
    scan_cmd.add_argument("--only", action="append", default=[], help="limit to these rule ids")

    rules_cmd = sub.add_parser("rules", help="list every rule with its reasoning")
    rules_cmd.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def run_rules(as_json: bool) -> int:
    if as_json:
        print(report.dumps([
            {"id": item.id, "level": item.level, "title": item.title, "fix": item.fix}
            for item in RULE_ORDER
        ]))
        return 0
    for item in RULE_ORDER:
        print(f"{item.id}  {item.level:<7}  {item.title}")
        print(f"          fix: {item.fix}")
    return 0


def run_scan(args) -> int:
    files = find_files(args.targets or ["."])
    if not files:
        print("composelint: no compose files found", file=sys.stderr)
        return 2

    total = []
    text_blocks = []
    json_docs = []
    sarif_runs = []
    for path in files:
        label = _relativize(path)
        try:
            compose = load(path)
        except Exception as error:  # noqa: BLE001 - the message is the product
            print(f"composelint: {label}: {error}", file=sys.stderr)
            return 2
        findings = scan(compose, args.only)
        total.extend(findings)
        text_blocks.append(report.text(label, findings))
        json_docs.append(report.json_document(label, findings))
        sarif_runs.append(report.sarif(label, findings, RULES))

    if args.format == "text":
        header = (f"composelint {__about__.__version__} · {len(files)} files · "
                  f"{len(total)} findings")
        print(header)
        for block in text_blocks:
            print(block, end="")
        print(report.summary_line(total))
    elif args.format == "json":
        if len(json_docs) == 1:
            print(report.dumps(json_docs[0]), end="")
        else:
            print(report.dumps({"tool": "composelint", "files": json_docs}), end="")
    else:
        merged = sarif_runs[0] if len(sarif_runs) == 1 else _merge(sarif_runs)
        print(report.dumps(merged), end="")

    if args.fail_on == "none" or not total:
        return 0
    threshold = LEVEL_RANK[args.fail_on]
    return 1 if any(LEVEL_RANK[item.level] >= threshold for item in total) else 0


def _merge(runs):
    base = runs[0]
    driver = base["runs"][0]["tool"]["driver"]
    results, rules = [], {}
    for run in runs:
        entry = run["runs"][0]
        for rule in entry["tool"]["driver"]["rules"]:
            rules[rule["id"]] = rule
        results.extend(entry["results"])
    driver["rules"] = list(rules.values())
    base["runs"][0]["results"] = results
    return base


def _utf8_streams() -> None:
    """Windows consoles default to cp1252, which cannot encode the report.

    The alternative is ASCII-only output, and that would make the product worse
    everywhere to fix one platform.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):  # already written to, or not a tty
                pass


def main(argv=None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "scan"):
        if args.command is None:
            args = parser.parse_args(["scan"])
        return run_scan(args)
    if args.command == "rules":
        return run_rules(args.format == "json")
    parser.print_help()
    return 2