"""Render findings as unified diffs (vulnerable line -> suggested patch).

The "diff format" the user asked for: every finding shows the offending source
line and a proposed fix as a `diff --git`-style unified hunk.
"""
from __future__ import annotations

import difflib
import re

from . import rules

# Capture a tainted expression argument to feed into the patch hint.
_EXPR_RE = re.compile(
    r"(\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[[^\]]*\]"
    r"|\$\w+(?:\s*\[[^\]]*\])?)"
)


def suggest_patch(vuln_class: str, line: str) -> str:
    """Produce a suggested replacement for `line` given the vuln class."""
    hint = rules.PATCH_HINT.get(vuln_class, "sanitize/validate the tainted input")
    m = _EXPR_RE.search(line)
    expr = m.group(1) if m else "$input"
    replacement = hint.replace("EXPR", expr)
    indent = line[: len(line) - len(line.lstrip())]
    # Keep it as an inline suggestion comment so the diff is human-reviewable.
    return f"{indent}// FIX: {replacement}\n{line.rstrip()}"


def unified(
    rel_path: str,
    line_no: int,
    original_line: str,
    vuln_class: str,
    context: int = 0,
) -> str:
    """Return a unified-diff string for a single-line fix suggestion."""
    orig = [original_line.rstrip("\n") + "\n"]
    patched_text = suggest_patch(vuln_class, original_line)
    patched = [l + "\n" for l in patched_text.splitlines()]
    diff = difflib.unified_diff(
        orig,
        patched,
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        lineterm="\n",
    )
    # Rewrite the @@ header to reflect the real line number.
    out = []
    for d in diff:
        if d.startswith("@@"):
            out.append(f"@@ -{line_no} +{line_no} @@\n")
        else:
            out.append(d)
    return "".join(out)
