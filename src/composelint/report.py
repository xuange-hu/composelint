"""Output: text for humans, JSON for scripts, SARIF for GitHub code scanning."""

from __future__ import annotations

import json
from typing import List

from . import __about__
from .rules import ERROR, LEVEL_RANK, NOTE, WARNING, Finding, counts

_LETTER = {ERROR: "E", WARNING: "W", NOTE: "N"}
_LEVEL_WORD = {ERROR: "error", WARNING: "warning", NOTE: "note"}


def text(path_label: str, findings: List[Finding]) -> str:
    if not findings:
        return f"{path_label}: no findings\n"
    width = max(len(item.rule) for item in findings)
    lines = [path_label]
    for item in findings:
        lines.append(
            f"  {item.line:>4}  {_LETTER[item.level]}  {item.rule:<{width}}  "
            f"{item.message}  [{item.service}]"
        )
    return "\n".join(lines) + "\n"


def summary_line(findings: List[Finding]) -> str:
    tally = counts(findings)
    worst = max((item.level for item in findings), key=lambda lv: LEVEL_RANK[lv], default=None)
    body = f"{len(findings)} findings ({tally[ERROR]} error, {tally[WARNING]} warning, {tally[NOTE]} note)"
    return f"{body} · max {worst}" if worst else f"{body} · clean"


def json_document(path_label: str, findings: List[Finding]) -> dict:
    return {
        "tool": "composelint",
        "version": __about__.__version__,
        "file": path_label,
        "summary": counts(findings),
        "findings": [
            {
                "ruleId": item.rule,
                "level": _LEVEL_WORD[item.level],
                "line": item.line,
                "service": item.service,
                "message": item.message,
                "fix": item.fix,
            }
            for item in findings
        ],
    }


def sarif(path_label: str, findings: List[Finding], rules) -> dict:
    """A SARIF 2.1.0 document with one run and the rules that fired."""
    fired = {}
    for item in findings:
        fired.setdefault(item.rule, rules[item.rule])
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "composelint",
                        "version": __about__.__version__,
                        "informationUri": "https://github.com/xuange-hu/composelint",
                        "rules": [
                            {
                                "id": rule.id,
                                "name": rule.id,
                                "shortDescription": {"text": rule.title},
                                "fullDescription": {"text": rule.fix},
                                "defaultConfiguration": {"level": _sarif_level(rule.level)},
                            }
                            for rule in fired.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": item.rule,
                        "level": _sarif_level(item.level),
                        "message": {"text": item.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": path_label},
                                    "region": {"startLine": max(1, item.line)},
                                }
                            }
                        ],
                        "properties": {"service": item.service, "fix": item.fix},
                    }
                    for item in findings
                ],
            }
        ],
    }


def _sarif_level(level: str) -> str:
    return {ERROR: "error", WARNING: "warning", NOTE: "note"}[level]


def dumps(document: dict) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"