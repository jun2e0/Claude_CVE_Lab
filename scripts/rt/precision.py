"""Precision layer (stage-3 refinement) — auto-suppress recurring false-positive
classes and tag access-control boundaries on cross-verified candidates BEFORE
they are persisted.

Encodes the FP patterns repeatedly confirmed by manual review (see memory
`scan-recurring-fp-classes`) so the automated pass over the *non-deep-reviewed*
plugins emits fewer, better-triaged candidates. This does NOT replace Claude's
manual review (stage 2/5) or semgrep (stage 4) — it removes the noise those
layers kept having to reject by hand.

Design: operates on `VerifiedFinding` objects from ALL engines (custom taint,
semgrep, authz), called from `pipeline.scan_plugin()` right after `cross_verify`.
Conservative by construction — only downgrades on high-confidence signals so it
does not hide real bugs (recall loss is covered by stages 4 & 5).

  A. FP auto-suppression
     A1 vendored third-party libraries (freemius / CMB2 / Redux / vendor / ...)
     A2 SSRF/open-redirect to a hardcoded/constant host (1-hop var trace)
     A3 dead code (inside /* */ block comment, incl. `die();`+commented blocks)
     A4 fully-wrapped output sanitizer on the sink line (semgrep-only bypass fix)
  C. Access-control tagging
     resolve each finding's entry point (nopriv / authed-ajax / REST-open / admin)
     + ownership/capability guards -> annotate; downgrade clearly ownership-gated
     state-changes that are unreachable unauthenticated.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from . import rules

FP_VERDICT = "likely_false_positive"

# --------------------------------------------------------------------- A1 vendor
_VENDOR_RE = re.compile(
    r"(?:^|/)(freemius|cmb2|cmb|redux-core|reduxcore|reduxframework|redux|"
    r"options/inc/extensions|vendor|vendor_prefixed|[a-z0-9]+_vendor|node_modules|third-party|"
    r"thirdparty|action-scheduler|composer)(?:/|$)", re.I)


def _vendor_lib(file: str) -> str:
    m = _VENDOR_RE.search(file.replace("\\", "/"))
    return m.group(1).lower() if m else ""


# ------------------------------------------------------ A2 hardcoded-host SSRF
# URL argument that is a literal or an ALL_CAPS / class constant on the sink line.
_LITERAL_OR_CONST = re.compile(
    r"""(?:                                   # the URL argument is...
        ['"]https?://                         #   a literal URL, or
        | \b[A-Z_][A-Z0-9_]{3,}\b             #   an ALL_CAPS constant, or
        | \bself::[A-Z_]                      #   a class constant, or
        | \bstatic::[A-Z_]
    )""", re.X)
_SSRF_CALL = re.compile(r"\bwp_remote_(?:get|post|request|head)\s*\(\s*([^,()]*)")
# Where the URL argument is itself a CALL, `[^,()]*` above stops at that call's open paren and
# hands back just the function name, so the literal host inside it is never seen. Measured
# 2026-08-05 on cf7-invisible-recaptcha, which was reported as an unauthenticated SSRF for
#     wp_remote_get( add_query_arg( array(...), 'https://www.google.com/recaptcha/api/siteverify' ) )
# where the host is a hardcoded literal and the caller controls only query parameters.
_SSRF_CALL_OPEN = re.compile(r"\bwp_remote_(?:get|post|request|head)\s*\(")


def _balanced_arg(text: str, open_idx: int) -> str:
    """Text between the paren at `open_idx` and its match (or end of text if unterminated)."""
    depth, out = 0, []
    for ch in text[open_idx:]:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        out.append(ch)
    return "".join(out)
_SAMEORIGIN = re.compile(
    r"\bwp_(?:safe_)?redirect\s*\(\s*(?:home_url|site_url|admin_url|self_admin_url|"
    r"wp_login_url|network_admin_url|get_permalink|get_author_posts_url)\s*\(")
_ASSIGN = lambda v: re.compile(r"\$" + re.escape(v) + r"\s*=\s*(.+?);")


def _url_is_hardcoded(code: str, lines: list[str], idx: int) -> bool:
    """True if the SSRF sink's URL resolves to a literal/constant host (not taint)."""
    m = _SSRF_CALL.search(code)
    if not m:
        return bool(_LITERAL_OR_CONST.search(code))  # e.g. curl / fsockopen literal
    arg = m.group(1).strip()
    # literal or constant directly in the call
    if _LITERAL_OR_CONST.search(arg):
        return True
    # The URL argument is a CALL (add_query_arg / esc_url_raw / sprintf / trailingslashit ...).
    # Read its FULL balanced text instead of the truncated name. Suppress only when that text
    # holds a literal host AND carries no request source of its own: a request source anywhere
    # in there means the base URL may be attacker-influenced, so the candidate must survive.
    mo = _SSRF_CALL_OPEN.search(code)
    if mo:
        full = _balanced_arg(code, mo.end() - 1)
        if full and "(" in full:
            if rules.SOURCE_RE.search(full):
                return False
            if _LITERAL_OR_CONST.search(full):
                return True
    # a bare variable -> 1-hop trace its assignment in the enclosing function
    vm = re.match(r"\$(\w+)\b", arg)
    if not vm:
        return False
    var = vm.group(1)
    start = 0
    for i in range(idx, -1, -1):
        if re.search(r"\bfunction\s+\w+\s*\(", lines[i]):
            start = i
            break
    for i in range(start, idx + 1):
        am = _ASSIGN(var).search(lines[i])
        if am:
            rhs = am.group(1)
            # tainted assignment -> not hardcoded (leave as real candidate)
            if rules.SOURCE_RE.search(rhs):
                return False
            if _LITERAL_OR_CONST.search(rhs):
                return True
    return False


# ----------------------------------------------------------- A3 dead code
def _block_comment_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """Line-index ranges (inclusive) that fall inside /* ... */ block comments."""
    ranges: list[tuple[int, int]] = []
    in_block = False
    bstart = 0
    for i, ln in enumerate(lines):
        s = ln
        pos = 0
        while True:
            if not in_block:
                o = s.find("/*", pos)
                if o == -1:
                    break
                in_block = True
                bstart = i
                pos = o + 2
            else:
                c = s.find("*/", pos)
                if c == -1:
                    break
                in_block = False
                ranges.append((bstart, i))
                pos = c + 2
    if in_block:
        ranges.append((bstart, len(lines) - 1))
    return ranges


def _is_dead(lines: list[str], idx: int, ranges: list[tuple[int, int]]) -> bool:
    for a, b in ranges:
        if a <= idx <= b:
            return True
    return False


# ------------------------------------------------- A4 fully-wrapped sanitizer
# The whole echoed/queried value is wrapped by a strong sanitizer on the line.
_FULLWRAP = {
    "xss": re.compile(r"\b(?:echo|print|return|=)\s*\(?\s*"
                      r"(?:esc_html|esc_attr|esc_url|esc_url_raw|esc_textarea|esc_js|"
                      r"wp_json_encode|json_encode|absint|intval|floatval|"
                      r"sanitize_email|number_format(?:_i18n)?|count|wp_kses_post|wp_kses)\s*\("),
    "open_redirect": re.compile(r"\bwp_safe_redirect\s*\(|wp_validate_redirect\s*\("),
    "sqli": re.compile(r"->\s*prepare\s*\("),
    "header_injection": re.compile(r"\bheader\s*\(\s*['\"][^'\"$]*['\"]\s*\)"),  # static header string
}


def _fully_wrapped(vuln_class: str, code: str) -> bool:
    rx = _FULLWRAP.get(vuln_class)
    return bool(rx and rx.search(code))


# --------------------------------------------- A5 literal-arg file read (not LFI)
# file_get_contents('php://input') reads the REQUEST BODY, not a path; and any
# file op whose first argument is a pure string literal (no $var interpolation)
# cannot be path-controlled. Both are ubiquitous in webhook handlers and flagged
# as LFI because 'php://input' is also a taint SOURCE token. Suppress them.
_FILE_READ = (r"file_get_contents|readfile|fopen|fread|file|show_source|"
              r"highlight_file|include|include_once|require|require_once")
_LITERAL_FILE_ARG = re.compile(
    r"\b(?:" + _FILE_READ + r")\s*\(\s*(?:@\s*)?"
    r"['\"](?:php://input|php://stdin|[^'\"$`{]*)['\"]\s*[),;]")
# a literal that is clearly php://input even mid-expression (e.g. json_decode(@file_get_contents('php://input')))
_PHP_INPUT = re.compile(r"['\"]php://(?:input|stdin)['\"]")


def _literal_file_read(vuln_class: str, code: str) -> bool:
    if vuln_class not in ("lfi", "path_traversal"):
        return False
    return bool(_PHP_INPUT.search(code) or _LITERAL_FILE_ARG.search(code))


# ------------------------------------------------------------- C authz tagging
_NOPRIV = lambda fn: re.compile(r"wp_ajax_nopriv_[\w-]+['\"]?\s*,\s*(?:'[^']*'|\"[^\"]*\"|array\s*\([^)]*['\"]?" + re.escape(fn))
_REST_OPEN = re.compile(r"permission_callback['\"]?\s*(?:=>|,)\s*(?:'__return_true'|\"__return_true\"|function\s*\([^)]*\)\s*\{\s*return\s+true)")
_OWNERSHIP = re.compile(
    r"current_user_can\s*\(\s*['\"](?:edit_post|edit_posts|edit_user|edit_others|"
    r"delete_post|delete_others|manage_options|publish_posts|upload_files)"
    r"|->post_author\b|get_current_user_id\s*\(\)|author'\s*\]\s*==|!==\s*\(int\)")
_EXT_WHITELIST = re.compile(r"\$allowed\s*=\s*(?:\[|array\()[^]\)]*(?:jpe?g|png|gif|webp|pdf)")


def _enclosing_fn(lines: list[str], idx: int) -> tuple[str, int]:
    for i in range(idx, -1, -1):
        m = re.search(r"\bfunction\s+(\w+)\s*\(", lines[i])
        if m:
            return m.group(1), i
    return "", 0


def _auth_boundary(text: str, lines: list[str], idx: int) -> tuple[str, bool]:
    """Return (boundary_label, ownership_gated). boundary in
    {unauth, authed, rest-open, unknown}."""
    fn, fstart = _enclosing_fn(lines, idx)
    ownership = bool(_OWNERSHIP.search("\n".join(lines[fstart:idx + 1]))
                     or _EXT_WHITELIST.search("\n".join(lines[fstart:idx + 60] if idx + 60 < len(lines) else lines[fstart:])))
    boundary = "unknown"
    if fn:
        # is this function registered for unauthenticated access anywhere in the file?
        if re.search(r"wp_ajax_nopriv_[\w-]+['\"]\s*,\s*(?:array\s*\([^)]*|['\"]?)[^)]*\b" + re.escape(fn) + r"\b", text) \
           or re.search(r"admin_post_nopriv_[\w-]+['\"]\s*,\s*[^)]*\b" + re.escape(fn) + r"\b", text):
            boundary = "unauth"
        elif re.search(r"wp_ajax_[\w-]+['\"]\s*,\s*[^)]*\b" + re.escape(fn) + r"\b", text):
            boundary = "authed"
    if boundary == "unknown" and _REST_OPEN.search(text):
        boundary = "rest-open"
    return boundary, ownership


# ------------------------------------------------------------------- driver
@lru_cache(maxsize=512)
def _read(path: str) -> tuple[str, tuple[str, ...]]:
    try:
        t = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return "", ()
    return t, tuple(t.splitlines())


def refine(vfs: list, root: Path) -> dict:
    """Downgrade recurring-FP candidates and annotate auth boundaries in place.
    Returns a counts dict for logging."""
    from .verifier import POSITIVE_VERDICTS, CONFIDENCE
    counts = {"vendor": 0, "hardcoded_ssrf": 0, "dead_code": 0,
              "sanitized": 0, "literal_read": 0, "ownership_gated": 0, "authz_tagged": 0,
              "axis_kept": 0}
    root = Path(root)

    for vf in vfs:
        if vf.verdict not in POSITIVE_VERDICTS:
            continue
        # engine 7 rows carry their own, class-SPECIFIC qualification test, and "sanitized" is not
        # one judgement but several: intval() ends a SQL injection and ends nothing at all for an
        # auth bypass, where the identity is the payload and the cast is what makes it valid.
        # Applying this layer's class-generic sanitizer notion to them would silently delete rows
        # the axis already vetted. Structural suppressors (vendor code, dead code) still apply -
        # those are true regardless of class.
        axis_row = vf.verdict == "axis_review"
        text, lines = _read(str(root / vf.file))
        lines = list(lines)
        idx = max(0, min(vf.line - 1, len(lines) - 1)) if lines else 0

        def _fp(reason_key: str, note: str):
            vf.verdict = FP_VERDICT
            vf.confidence = CONFIDENCE[FP_VERDICT]
            vf.rationale = f"[precision:{reason_key}] {note} " + vf.rationale
            counts[reason_key] += 1

        # A1 vendor
        lib = _vendor_lib(vf.file)
        if lib:
            _fp("vendor", f"vendored third-party library ('{lib}'), not plugin-authored attack surface.")
            continue

        # A3 dead code
        if lines and _is_dead(lines, idx, _block_comment_ranges(lines)):
            _fp("dead_code", "sink is inside a /* */ block comment (dead/deprecated code).")
            continue

        # A2 hardcoded-host SSRF / same-origin redirect
        if vf.vuln_class in ("ssrf", "open_redirect") and lines:
            if _url_is_hardcoded(vf.code, lines, idx) or (
                    vf.vuln_class == "open_redirect" and _SAMEORIGIN.search(vf.code)):
                _fp("hardcoded_ssrf", "request/redirect target is a hardcoded literal/constant host (not user-controlled).")
                continue

        if axis_row:
            counts["axis_kept"] += 1
            continue

        # A5 literal-arg file read (php://input body read / literal path — not LFI)
        if _literal_file_read(vf.vuln_class, vf.code):
            _fp("literal_read", "file op reads php://input (request body) or a literal path, not a user-controlled file.")
            continue

        # A4 fully-wrapped sanitizer on the line (fixes semgrep-only bypass)
        if _fully_wrapped(vf.vuln_class, vf.code):
            _fp("sanitized", "the sink value is fully wrapped by a class-appropriate sanitizer on the line.")
            continue

        # C access-control tagging (annotate; downgrade clear ownership-gated state-change)
        if lines:
            boundary, ownership = _auth_boundary(text, lines, idx)
            if boundary != "unknown" or ownership:
                counts["authz_tagged"] += 1
                tag = f"[authz] entry={boundary}; ownership/cap-guard={'yes' if ownership else 'no'}."
                vf.rationale = tag + " " + vf.rationale
                # a write/upload/delete sink that is ownership/capability gated is not
                # unauth-exploitable -> downgrade (state change requires the real owner).
                if ownership and boundary in ("authed", "unknown") and vf.vuln_class in (
                        "file_upload", "path_traversal", "sqli", "open_redirect", "deserialize"):
                    _fp("ownership_gated", "state-changing sink is behind an ownership/capability check; not reachable unauthenticated.")
                    continue

    return counts
