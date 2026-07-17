"""Engine 1 (MAIN): custom PHP taint-flow scanner for WordPress plugins/themes.

Approach (heuristic, file-local):
  1. Build a per-file taint map: variables assigned directly from a source.
     - $x = $_GET['a']            -> $x tainted
     - $x = sanitize_text_field($_POST['a'])  -> $x SAFE (sanitized at assignment)
  2. For each line, match known sinks per vuln class. A sink is a candidate when
     its argument references a source directly or a tainted variable.
  3. Class-relevant sanitizer on the sink line -> mark sanitized (likely FP).
  4. Guard audit (independent): scan the enclosing function for nonce/capability/
     auth guards -> recorded for the cross-verifier.

Limitations (documented on purpose; the cross-verifier compensates):
  - single-file, mostly single-line taint (no full interprocedural flow)
  - regex-based, so it OVER-reports; precision comes from cross-verification.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import rules, difffmt
from .models import Finding

_ASSIGN_RE = re.compile(r"\$(\w+)\s*(?:\.)?=\s*(.+?);")
_VAR_REF = lambda name: re.compile(r"\$" + re.escape(name) + r"\b")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_COMMENT_START = ("//", "#", "*", "/*")


_SKIP_DIRS = {"vendor", "vendor_prefixed", "node_modules", "tests", "test",
              "__tests__", "build", "dist", "third-party", "libs"}


def _iter_php_files(root: Path):
    for p in root.rglob("*.php"):
        # skip bundled-vendor / test noise: not the plugin's own attack surface
        parts = {x.lower() for x in p.parts}
        if parts & _SKIP_DIRS:
            continue
        yield p


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(_COMMENT_START)


def _build_taint_map(lines: list[str]) -> dict[str, str]:
    """var name -> 'tainted' or 'safe' (sanitized at assignment)."""
    taint: dict[str, str] = {}
    for raw in lines:
        if _is_comment(raw):
            continue
        m = _ASSIGN_RE.search(raw)
        if not m:
            continue
        var, rhs = m.group(1), m.group(2)
        if rules.SOURCE_RE.search(rhs):
            # sanitized right at assignment across any class sanitizer?
            sanitized = any(sr.search(rhs) for sr in rules.SANITIZER_RE.values())
            taint[var] = "safe" if sanitized else "tainted"
    return taint


def _enclosing_guards(lines: list[str], idx: int) -> list[str]:
    """Scan upward from line idx to the enclosing function start, collecting guards."""
    start = 0
    for i in range(idx, -1, -1):
        if _FUNC_RE.search(lines[i]):
            start = i
            break
    scope = "\n".join(lines[start : idx + 1])
    found = [name for name, rx in rules.GUARD_RE.items() if rx.search(scope)]
    return found


def _line_is_tainted(line: str, taint: dict[str, str]) -> tuple[bool, str, str]:
    """Return (tainted?, source_token, tainted_var)."""
    msrc = rules.SOURCE_RE.search(line)
    if msrc:
        return True, msrc.group(0), ""
    for var, state in taint.items():
        if state == "tainted" and _VAR_REF(var).search(line):
            return True, "", var
    return False, "", ""


def scan_file(path: Path, root: Path, plugin: str, version: str) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []
    lines = text.splitlines()
    taint = _build_taint_map(lines)
    rel = str(path.relative_to(root)).replace("\\", "/")
    findings: list[Finding] = []

    for i, raw in enumerate(lines):
        if _is_comment(raw):
            continue
        for vuln_class, sink_list in rules.SINKS.items():
            for sink_name, sink_rx in sink_list:
                if not re.search(sink_rx, raw):
                    continue
                # wpdb->prepare itself is the FIX for sqli, not a sink
                if vuln_class == "sqli" and sink_name == "wpdb->prepare":
                    continue
                tainted, src_tok, tvar = _line_is_tainted(raw, taint)
                if not tainted:
                    continue
                san_rx = rules.SANITIZER_RE.get(vuln_class)
                sanitized = bool(san_rx and san_rx.search(raw))
                # if via a variable that was sanitized at assignment, it's safe too
                if tvar and taint.get(tvar) == "safe":
                    sanitized = True
                guards = _enclosing_guards(lines, i)
                code = raw.strip()
                f = Finding(
                    plugin=plugin,
                    version=version,
                    file=rel,
                    line=i + 1,
                    vuln_class=vuln_class,
                    engine="custom",
                    sink=sink_name,
                    source=src_tok,
                    code=code,
                    sanitized=sanitized,
                    guards=guards,
                    tainted_var=tvar,
                    severity_hint=rules.SEVERITY_HINT.get(vuln_class, "info"),
                    message=f"{vuln_class.upper()} candidate: source reaches {sink_name}"
                    + (" (sanitizer present)" if sanitized else " (no class sanitizer on line)"),
                    diff=difffmt.unified(rel, i + 1, raw, vuln_class),
                )
                findings.append(f)
    return findings


def scan_tree(root: Path, plugin: str, version: str) -> list[Finding]:
    findings: list[Finding] = []
    for php in _iter_php_files(root):
        findings.extend(scan_file(php, root, plugin, version))
    return findings
