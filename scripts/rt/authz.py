"""Engine 4: access-control / authorization auditor.

Taint scanners (engines 1-2) find "attacker input reaches a dangerous sink".
They are blind to the OPPOSITE bug: a required authorization check is *missing*
(broken access control, unauthenticated content disclosure, password-protection
bypass, low-privilege writes). This engine targets that class.

Method (heuristic, intentionally high-recall):
  1. Enumerate entry points and their auth posture:
       - add_action('wp_ajax_nopriv_<X>', handler)          -> UNAUTHENTICATED
       - register_ajax_action('<X>', handler, false)        -> unprotected custom router
       - register_rest_route(..., 'permission_callback' => '__return_true')
       - REST endpoint class with `permission_callback(){ return true; }`
       - add_action('admin_post_nopriv_<X>', handler)
  2. Resolve the handler function body (same file) and check for:
       - SENSITIVE operations (read/disclose post content+meta, or write options/
         meta/users/posts), and
       - the ABSENCE of any authorization guard (current_user_can / nonce /
         post_password_required / is_user_logged_in ...).
  3. Reachable-without-auth + sensitive op + no guard  ->  broken_access_control.

Findings are candidates for cross-verification / manual review, not proof — the
point is to stop MISSING this class (the lastudio password-bypass slipped past
engines 1-2 precisely because it has no taint flow).
"""
from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

# ---------------------------------------------------------------- guards
GUARD_RE = re.compile(
    r"current_user_can|user_can|map_meta_cap|is_super_admin"
    r"|wp_verify_nonce|check_ajax_referer|check_admin_referer|verify_request_nonce|verify_nonce"
    r"|is_user_logged_in|auth_redirect|post_password_required"
)

# ---------------------------------------------------------------- sensitive ops
SENSITIVE_READ = re.compile(
    r"get_post_meta|get_post_field|->print_element|get_builder_content_for_display"
    r"|->widget_callback|->callback\s*\(|_elementor_data|wp_get_nav_menu_items"
    r"|\bget_posts\s*\(|new\s+WP_Query|get_user_meta|get_userdata"
)
SENSITIVE_WRITE = re.compile(
    r"update_option|delete_option|update_post_meta|delete_post_meta|update_user_meta"
    r"|wp_insert_post|wp_update_post|wp_delete_post|wp_trash_post|wp_set_password"
    r"|wp_update_user|wp_insert_user|wp_create_user|add_role|->set_role|set_user_role"
)

# ---------------------------------------------------------------- entry points
_H = r"(?:\[\s*\$this\s*,\s*['\"](\w+)['\"]\s*\]|array\s*\(\s*\$this\s*,\s*['\"](\w+)['\"]\s*\)|['\"](\w+)['\"])"
NOPRIV_AJAX_RE = re.compile(r"add_action\(\s*['\"]wp_ajax_nopriv_([\w-]+)['\"]\s*,\s*" + _H)
ADMINPOST_NOPRIV_RE = re.compile(r"add_action\(\s*['\"]admin_post_nopriv_([\w-]+)['\"]\s*,\s*" + _H)
AUTHED_AJAX_RE = re.compile(r"add_action\(\s*['\"]wp_ajax_(?!nopriv_)([\w-]+)['\"]\s*,\s*" + _H)
UNPROTECTED_ACTION_RE = re.compile(
    r"register_ajax_action\(\s*['\"]([\w-]+)['\"]\s*,\s*" + _H + r"\s*,\s*(false|0|null)\s*\)")
REST_PUBLIC_INLINE_RE = re.compile(
    r"register_rest_route\([^;]*?permission_callback['\"]?\s*=>\s*['\"]__return_true['\"]", re.S)
PERM_TRUE_METHOD_RE = re.compile(
    r"function\s+permission_callback\s*\([^)]*\)\s*\{\s*return\s+true\s*;\s*\}")


def _handler_name(m: re.Match, start: int) -> str:
    # the handler capture groups are the 3 alternatives after the action group
    groups = m.groups()
    for g in groups[start:start + 3]:
        if g:
            return g
    return ""


def _strip_php_comments(text: str) -> str:
    """Remove /* */ block comments and // / # line comments so engine 4 does not
    flag commented-out registrations (e.g. a disabled add_action for a nopriv
    ajax handler). `(^|\\s)` before // avoids eating `http://` inside strings."""
    # preserve line count so reported line numbers stay correct
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    text = re.sub(r"(^|\s)//[^\n]*", r"\1", text)
    text = re.sub(r"(^|\s)#[^\n]*", r"\1", text)
    return text


def _extract_functions(text: str) -> dict[str, str]:
    """Rough PHP function-body extractor via brace matching (good enough for audit)."""
    out: dict[str, str] = {}
    for m in re.finditer(r"function\s+(\w+)\s*\([^)]*\)", text):
        name = m.group(1)
        i = text.find("{", m.end())
        if i == -1:
            continue
        depth, j = 0, i
        while j < len(text):
            c = text[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out[name] = text[i:j + 1]
    return out


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _analyze_handler(body: str) -> tuple[bool, list[str]]:
    """Return (has_sensitive_op, list of op labels). Guard presence checked by caller."""
    ops = []
    if SENSITIVE_READ.search(body):
        ops.append("reads/renders post content or meta")
    if SENSITIVE_WRITE.search(body):
        ops.append("writes option/meta/user/post")
    return (bool(ops), ops)


_THIS_CALL_RE = re.compile(r"\$this->(\w+)\s*\(")


def _is_guarded(body: str, lookup: dict[str, str], depth: int = 1) -> bool:
    """Guard present directly, or inside a called helper method (common pattern:
    handlers call a shared verify_and_get_params()/check_permission() that does
    check_ajax_referer + current_user_can). Resolves callees 1 level deep."""
    if GUARD_RE.search(body):
        return True
    if depth <= 0:
        return False
    for m in _THIS_CALL_RE.finditer(body):
        callee = lookup.get(m.group(1), "")
        if callee and _is_guarded(callee, lookup, depth - 1):
            return True
    return False


def scan_file(path: Path, root: Path, plugin: str, version: str,
              global_funcs: dict[str, str] | None = None) -> list[Finding]:
    try:
        text = _strip_php_comments(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    rel = str(path.relative_to(root)).replace("\\", "/")
    funcs = _extract_functions(text)
    lookup = dict(global_funcs or {})
    lookup.update(funcs)  # same-file definitions win
    findings: list[Finding] = []

    def emit(action: str, handler: str, line: int, access: str):
        body = lookup.get(handler, "")
        if not body and handler:
            # handler truly unresolved anywhere; note the exposed entry for review
            findings.append(Finding(
                plugin=plugin, version=version, file=rel, line=line,
                vuln_class="broken_access_control", engine="authz",
                sink=f"{access}:{action}", source="", code=f"{action} -> {handler}()",
                sanitized=False, guards=[], severity_hint="medium",
                message=f"{access} entry '{action}' -> {handler}() (handler unresolved; review authorization)",
            ))
            return
        guarded = _is_guarded(body, lookup)
        has_sensitive, ops = _analyze_handler(body)
        if not has_sensitive:
            return
        if guarded:
            return  # a guard exists in the handler -> likely OK, skip to keep signal high
        findings.append(Finding(
            plugin=plugin, version=version, file=rel, line=line,
            vuln_class="broken_access_control", engine="authz",
            sink=f"{access}:{action}", source="", code=f"{action} -> {handler}()",
            sanitized=False, guards=[], severity_hint="high",
            message=(f"{access} handler {handler}() {', '.join(ops)} with NO authorization guard "
                     f"(no current_user_can/nonce/post_password_required). Possible broken access control."),
        ))

    for m in NOPRIV_AJAX_RE.finditer(text):
        emit(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unauth-ajax")
    for m in ADMINPOST_NOPRIV_RE.finditer(text):
        emit(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unauth-admin-post")
    for m in UNPROTECTED_ACTION_RE.finditer(text):
        emit(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unprotected-ajax")
    # authenticated ajax: only flag when it WRITES without a capability check
    for m in AUTHED_AJAX_RE.finditer(text):
        handler = _handler_name(m, 1)
        body = lookup.get(handler, "")
        if body and SENSITIVE_WRITE.search(body) and not _is_guarded(body, lookup):
            findings.append(Finding(
                plugin=plugin, version=version, file=rel, line=_line_of(text, m.start()),
                vuln_class="broken_access_control", engine="authz",
                sink=f"authed-ajax:{m.group(1)}", source="", code=f"wp_ajax_{m.group(1)} -> {handler}()",
                sanitized=False, guards=[], severity_hint="medium",
                message=(f"Authenticated ajax {handler}() writes state with no capability/nonce guard "
                         f"(any logged-in user). Possible privilege escalation / broken access control."),
            ))

    # REST: public permission_callback + endpoint reads sensitive data
    if PERM_TRUE_METHOD_RE.search(text) or REST_PUBLIC_INLINE_RE.search(text):
        cb = lookup.get("callback", "")
        if cb and SENSITIVE_READ.search(cb) and not GUARD_RE.search(cb):
            m = PERM_TRUE_METHOD_RE.search(text) or REST_PUBLIC_INLINE_RE.search(text)
            findings.append(Finding(
                plugin=plugin, version=version, file=rel, line=_line_of(text, m.start()),
                vuln_class="broken_access_control", engine="authz",
                sink="rest:permission_callback=true", source="", code="permission_callback() { return true; }",
                sanitized=False, guards=[], severity_hint="medium",
                message=("Public REST endpoint (permission_callback returns true) whose callback reads "
                         "post content/meta. Review for unauthenticated data disclosure."),
            ))
    return findings


_SKIP = {"vendor", "vendor_prefixed", "node_modules", "tests", "test", "build", "dist"}


def _plugin_function_map(root: Path) -> dict[str, str]:
    """Global name->body map across the whole plugin, so a handler registered in
    one file but defined in another can still be resolved (and its guards seen).
    Reduces false positives from cross-file handlers (e.g. a nonce-checked ajax
    handler that lives in a separate includes/ file)."""
    fmap: dict[str, str] = {}
    for php in root.rglob("*.php"):
        if {p.lower() for p in php.parts} & _SKIP:
            continue
        try:
            fmap.update(_extract_functions(
                _strip_php_comments(php.read_text(encoding="utf-8", errors="replace"))))
        except Exception:
            continue
    return fmap


def scan_tree(root: Path, plugin: str, version: str) -> list[Finding]:
    global_funcs = _plugin_function_map(root)
    findings: list[Finding] = []
    for php in root.rglob("*.php"):
        if {p.lower() for p in php.parts} & _SKIP:
            continue
        findings.extend(scan_file(php, root, plugin, version, global_funcs))
    return findings
