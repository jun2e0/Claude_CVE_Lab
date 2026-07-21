"""Engine 5 (TIER 3): version-diff n-day discovery.

The pipeline scans the LATEST version. But maintainers frequently fix security
bugs SILENTLY (no advisory, changelog says "minor fixes"). When that happens,
every PRIOR version — still running on a large share of live sites — is a known-
vulnerable n-day. Diffing version N against N-1 surfaces those silent fixes:

  * ADDED authorization guard    a hunk that newly calls current_user_can /
    (missing-authZ n-day)         check_admin_referer / wp_verify_nonce /
                                  is_user_logged_in / post_password_required
                                  -> the prior version reached the same code with
                                  no such check (broken access control before vX).

  * ADDED sanitizer/escaper      echo $x            (old)
    (injection n-day)            echo esc_html($x)  (new)
                                  -> reflected/stored XSS, SQLi, path traversal,
                                  etc. exploitable in versions < vX.

  * REMOVED dangerous sink       a raw eval()/system()/unserialize()/variable
                                  include that disappeared -> was likely the bug.

This does NOT prove exploitability — it points manual review (stage 2/5) and the
dynamic verifier at the exact function+version to reproduce against. Honest by
construction: reports "candidate silent fix", the burden of proof stays on the
dynamic PoC on the OLD version in the local Docker target.

`diff_trees(old_root, new_root)` is pure/offline (unit-tested); `analyze()` adds
the wp.org fetch of the previous release.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, asdict
from pathlib import Path

from . import rules

_SKIP_DIRS = {"vendor", "vendor_prefixed", "node_modules", "tests", "test",
              "build", "dist", "third-party", "thirdparty", "libs"}

# security-relevant added-line signals ------------------------------------
_ADDED_GUARD = re.compile(
    r"current_user_can|user_can|map_meta_cap|is_super_admin"
    r"|check_admin_referer|check_ajax_referer|wp_verify_nonce|verify_nonce"
    r"|is_user_logged_in|auth_redirect|post_password_required"
    r"|wp_die\s*\(|wp_send_json_error|->die\s*\(")
_ADDED_SANI = re.compile(
    r"esc_html|esc_attr|esc_url|esc_url_raw|esc_js|esc_textarea|wp_kses(?:_post)?"
    r"|sanitize_[a-z_]+|absint|intval|floatval|\(\s*int\s*\)|htmlspecialchars"
    r"|->prepare\s*\(|esc_sql|wp_validate_redirect|wp_safe_redirect|validate_file"
    r"|sanitize_file_name|wp_check_filetype")
# combined sink regex (reuse the taint rules) to spot newly-wrapped sinks
_ANY_SINK = re.compile("|".join(rx for lst in rules.SINKS.values() for _, rx in lst))
# a REMOVED sink only signals a likely-patched bug when it is genuinely dangerous;
# echo/print/header/redirect churn constantly in template edits (noise), so the
# removed-sink category is restricted to high-severity classes.
_DANGEROUS_CLASSES = ("rce", "sqli", "lfi", "path_traversal", "deserialize",
                      "ssrf", "file_upload")
_DANGEROUS_SINK = re.compile("|".join(
    rx for cls in _DANGEROUS_CLASSES for _, rx in rules.SINKS[cls]))
_FUNC = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass
class NDayFinding:
    file: str
    new_line: int
    category: str        # missing_authz | injection | removed_sink
    signal: str          # the guard/sanitizer/sink token that changed
    enclosing_func: str
    old_snippet: str
    new_snippet: str
    note: str

    def to_dict(self) -> dict:
        return asdict(self)


def _iter_php(root: Path):
    for p in root.rglob("*.php"):
        if {x.lower() for x in p.parts} & _SKIP_DIRS:
            continue
        yield p


def _rel_map(root: Path) -> dict[str, Path]:
    return {str(p.relative_to(root)).replace("\\", "/"): p for p in _iter_php(root)}


def _read_lines(p: Path) -> list[str]:
    try:
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []


def _enclosing_func(lines: list[str], idx: int) -> str:
    for i in range(min(idx, len(lines) - 1), -1, -1):
        m = _FUNC.search(lines[i])
        if m:
            return m.group(1)
    return ""


def _signal(rx: re.Pattern, text: str) -> str:
    m = rx.search(text)
    return m.group(0) if m else ""


def diff_file(rel: str, old: list[str], new: list[str]) -> list[NDayFinding]:
    """Classify security-relevant changes between two versions of one file."""
    out: list[NDayFinding] = []
    sm = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        old_block = old[i1:i2]
        new_block = new[j1:j2]
        old_txt = "\n".join(old_block)
        new_txt = "\n".join(new_block)

        # 1) authorization guard ADDED (insert or replace) and absent before
        if tag in ("insert", "replace"):
            for k, ln in enumerate(new_block):
                g = _signal(_ADDED_GUARD, ln)
                if g and not _ADDED_GUARD.search(old_txt):
                    fn = _enclosing_func(new, j1 + k)
                    out.append(NDayFinding(
                        file=rel, new_line=j1 + k + 1, category="missing_authz",
                        signal=g, enclosing_func=fn, old_snippet=old_txt.strip()[:160],
                        new_snippet=ln.strip()[:160],
                        note=(f"vNEW adds an authorization/guard call ('{g}') in {fn or 'this hunk'} "
                              "that the previous version lacked -> broken access control before this "
                              "version (n-day candidate).")))
                    break

        # 2) sanitizer/escaper ADDED around a value (replace where old had none)
        if tag in ("replace", "insert"):
            for k, ln in enumerate(new_block):
                s = _signal(_ADDED_SANI, ln)
                if s and not _ADDED_SANI.search(old_txt) and (
                        _ANY_SINK.search(ln) or _ANY_SINK.search(old_txt) or tag == "replace"):
                    fn = _enclosing_func(new, j1 + k)
                    out.append(NDayFinding(
                        file=rel, new_line=j1 + k + 1, category="injection",
                        signal=s, enclosing_func=fn, old_snippet=old_txt.strip()[:160],
                        new_snippet=ln.strip()[:160],
                        note=(f"vNEW wraps a value in '{s}' where the previous version did not "
                              "-> injection (XSS/SQLi/traversal) exploitable before this version "
                              "(n-day candidate).")))
                    break

        # 3) dangerous sink REMOVED (delete/replace) and gone in new
        if tag in ("delete", "replace"):
            snk = _signal(_DANGEROUS_SINK, old_txt)
            if snk and not _DANGEROUS_SINK.search(new_txt):
                fn = _enclosing_func(old, i1)
                out.append(NDayFinding(
                    file=rel, new_line=j1 + 1, category="removed_sink",
                    signal=snk, enclosing_func=fn, old_snippet=old_txt.strip()[:160],
                    new_snippet=new_txt.strip()[:160],
                    note=(f"A dangerous sink ('{snk}') present in the previous version was removed/"
                          "rewritten -> likely the patched bug (n-day candidate before this version).")))
    return out


def diff_trees(old_root: Path, new_root: Path) -> list[NDayFinding]:
    """Diff every PHP file present in both versions. Pure/offline."""
    old_root, new_root = Path(old_root), Path(new_root)
    old_map, new_map = _rel_map(old_root), _rel_map(new_root)
    findings: list[NDayFinding] = []
    for rel, npath in new_map.items():
        opath = old_map.get(rel)
        if not opath:
            continue  # new file; no prior baseline to diff for n-day
        old_lines, new_lines = _read_lines(opath), _read_lines(npath)
        if old_lines == new_lines:
            continue
        findings.extend(diff_file(rel, old_lines, new_lines))
    return findings


# ------------------------------------------------------------------- version order
_NUM = re.compile(r"\d+")


def version_key(v: str) -> tuple:
    return tuple(int(x) for x in _NUM.findall(v)) or (0,)


def previous_version(versions: list[str], current: str) -> str | None:
    """The highest published version strictly below `current`."""
    ck = version_key(current)
    below = [v for v in versions if version_key(v) < ck]
    if not below:
        return None
    return max(below, key=version_key)


def analyze(slug: str, current_root: Path, current_version: str,
            prev_version: str | None = None, verbose: bool = True) -> dict:
    """Fetch the previous release and diff it against the current working copy.
    Returns {slug, current, previous, findings:[...], error}."""
    from . import wporg  # local import: keeps offline unit tests dependency-free
    res = {"slug": slug, "current": current_version, "previous": None,
           "findings": [], "error": ""}
    try:
        versions = list(wporg.get_versions(slug).keys())
        prev = prev_version or previous_version(versions, current_version)
        if not prev:
            res["error"] = "no earlier version published"
            return res
        res["previous"] = prev
        if verbose:
            print(f"  [versiondiff] {slug}: {prev} -> {current_version}")
        old_root = wporg.download_plugin_version(slug, prev)
    except Exception as e:  # noqa: BLE001
        res["error"] = f"fetch failed: {e}"
        return res
    findings = diff_trees(old_root, Path(current_root))
    res["findings"] = [f.to_dict() for f in findings]
    return res
