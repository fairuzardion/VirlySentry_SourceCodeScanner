import os
import re
from typing import List, Optional

from virlysentry.analyzers.go_bridge import analyze_go
from virlysentry.analyzers.python_ast import analyze_python
from virlysentry.config.loader import Rule, ScanSettings
from virlysentry.core.file_walker import file_extension
from virlysentry.core.lexer import SourceMap
from virlysentry.core.models import Confidence, Finding

# Regex rules replaced by the AST analyzers (used only as a fallback).
PY_SUPERSEDED = {
    "SQLI-PY-001", "SQLI-PY-002", "SQLI-PY-003", "CMDI-PY-001", "CMDI-PY-002", "EVAL-PY-001",
    "DESER-PY-001", "DESER-PY-002", "LFI-PY-001", "PATHTRAV-PY-001", "SSRF-PY-001",
    "SSRF-REDIRECT-001", "XSS-FLASK-001", "XSS-PY-001", "MISCONF-FLASK-001", "CRYPTO-TLS-001",
}
GO_SUPERSEDED = {
    "SQLI-GO-001", "SQLI-GO-002", "CMDI-GO-001", "PATHTRAV-GO-001", "SSRF-GO-001",
    "SSRF-REDIRECT-GO-001", "XSS-GO-001", "CRYPTO-GO-001", "CRYPTO-GO-002", "XXE-GO-001",
}
# Rules whose evidence legitimately lives inside a string literal.
IN_STRING_PREFIXES = ("SECRET-", "AUTH-", "CRYPTO-TLS-", "VULN-", "MISCONF-", "XSS-", "CUSTOM-")

PLACEHOLDER = re.compile(
    r"(?i)change[_-]?me|example|placeholder|dummy|your[_-]|insert[_-]|replace[_-]|\bx{4,}|\*{3,}|<[^>]+>|\$\{|\{\{|%s"
)
URL_PASSWORD = re.compile(r"://[^:/\s\"']+:([^@/\s\"']+)@")
QUOTED = re.compile(r"[\"']([^\"']*)[\"']")


def _is_placeholder(matched: str) -> bool:
    url = URL_PASSWORD.search(matched)
    if url:
        secret = url.group(1)
    else:
        values = QUOTED.findall(matched)
        secret = values[-1] if values else matched
    return (bool(PLACEHOLDER.search(secret)) or len(set(secret)) <= 2
            or secret.lower() in {"password", "secret", "pass"})


class RuleEngine:
    def __init__(self, rules: List[Rule], settings: ScanSettings):
        self._settings = settings
        self._rules = {r.id: r for r in rules}
        self._compiled = []
        for rule in rules:
            try:
                compiled = re.compile(rule.pattern, re.MULTILINE)
            except re.error as exc:
                raise ValueError(f"Invalid regex in rule '{rule.id}': {exc}") from exc
            self._compiled.append((rule, compiled))

    def scan(self, file_paths: List[str]) -> List[Finding]:
        go_files = [p for p in file_paths if file_extension(p) == ".go"]
        report = analyze_go([os.path.abspath(p) for p in go_files]) if go_files else None
        go_hits = {}
        if report is not None:
            failed = set(report["failed"])
            go_hits = {p: [] for p in go_files if os.path.abspath(p) not in failed}
            by_abs = {os.path.abspath(p): p for p in go_hits}
            for h in report["findings"]:
                go_hits[by_abs[h["file"]]].append((h["rule_id"], h["line"], h["column"], h["confidence"]))

        findings: List[Finding] = []
        for path in file_paths:
            findings.extend(self.scan_file(path, go_hits.get(path)))
        return findings

    def scan_file(self, file_path: str, ast_hits: Optional[list] = None) -> List[Finding]:
        ext = file_extension(file_path)
        applicable = [(r, c) for r, c in self._compiled if ext in r.extensions]
        if not applicable and ext not in (".py", ".go"):
            return []
        try:
            with open(file_path, "r", encoding="utf-8-sig", errors="ignore") as fh:
                content = fh.read()
        except OSError:
            return []

        lines = content.split("\n")
        superseded = set()
        if ext == ".py":
            ast_hits = analyze_python(content)
            superseded = PY_SUPERSEDED if ast_hits is not None else set()
        elif ext == ".go" and ast_hits is not None:
            superseded = GO_SUPERSEDED

        found = {}

        def add(rule: Rule, line: int, column: int, confidence: str):
            text = lines[line - 1] if 0 < line <= len(lines) else ""
            if self._settings.ignore_inline_marker in text or (rule.id, line) in found:
                return
            found[(rule.id, line)] = Finding(
                rule_id=rule.id, title=rule.name, severity=rule.severity, file_path=file_path,
                line_number=line, column=column, code_snippet=text.strip()[:300],
                scenario=rule.scenario, recommendation=rule.recommendation,
                fixed_example=rule.fixed_example.strip(), category=rule.category,
                cwe=rule.cwe, owasp=rule.owasp, confidence=confidence,
            )

        for rule_id, line, column, confidence in ast_hits or []:
            if rule_id in self._rules:  # respects disabled rules and --replace-rules
                add(self._rules[rule_id], line, column, confidence)

        source = SourceMap(content, ext)
        for rule, compiled in applicable:
            if rule.id in superseded:
                continue
            for match in compiled.finditer(content):
                offset = match.start() + len(match.group(0)) - len(match.group(0).lstrip())
                kind = source.kind_at(offset)
                # CWE-255 deliberately looks for passwords written in comments.
                if kind == "c" and rule.id != "CWE-255-001":
                    continue
                if kind == "s" and not rule.id.startswith(IN_STRING_PREFIXES):
                    continue
                if rule.id.startswith("SECRET-") and _is_placeholder(match.group(0)):
                    continue
                line = content.count("\n", 0, offset) + 1
                column = offset - content.rfind("\n", 0, offset)
                add(rule, line, column, rule.confidence)
        return list(found.values())

    def meets(self, finding: Finding, minimum: Confidence) -> bool:
        return Confidence[finding.confidence.upper()] >= minimum
