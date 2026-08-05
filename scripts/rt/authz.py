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
# Legacy combined guard (kept for the REST-read path). Granular kinds below are
# what the entry-point logic uses so a NONCE is not mistaken for an authZ boundary.
GUARD_RE = re.compile(
    r"current_user_can|user_can|map_meta_cap|is_super_admin"
    r"|wp_verify_nonce|check_ajax_referer|check_admin_referer|verify_request_nonce|verify_nonce"
    r"|is_user_logged_in|auth_redirect|post_password_required"
)

# Granular guard kinds. KEY INSIGHT: a nonce is a CSRF token, not authorization —
# and for a `nopriv` (logged-out) caller every WordPress nonce is identical, i.e.
# a public token. So nonce != authorization for unauthenticated entry points.
CAP_RE = re.compile(r"current_user_can|user_can|map_meta_cap|is_super_admin|->can\s*\(|LSD_Capability::can")
# Ownership = a COMPARISON that ties the action to the current user (not a mere
# read of post_author). A bare `$post->post_author` read is NOT an authZ check.
OWNERSHIP_RE = re.compile(
    r"->ID\s*[!=]==?"                                          # $user->ID != $x
    r"|get_current_user_id\s*\(\s*\)\s*[!=]==?"                # get_current_user_id() !== ...
    r"|[!=]==?\s*get_current_user_id\s*\("                     # ... !== get_current_user_id()
    r"|post_author\s*[!=]==?\s*(?:get_current_user_id|\$)"     # post_author != get_current_user_id()/$var
    r"|current_user_can\s*\(\s*['\"](?:edit|delete|read)_[a-z_]+['\"]\s*,"  # cap check w/ object id
)
LOGGEDIN_RE = re.compile(r"is_user_logged_in|auth_redirect|wp_get_current_user\s*\(\)\s*->\s*ID")
NONCE_RE = re.compile(r"wp_verify_nonce|check_ajax_referer|check_admin_referer|verify_request_nonce|verify_nonce")
PWPROTECT_RE = re.compile(r"post_password_required")
# nonce action string used, so we can check whether it is publicly minted (issue #3).
# The first argument is frequently a CALL, not a bare variable -- e.g. DTX's
# wp_verify_nonce(wpcf7dtx_array_has_key('n', $_POST), 'wpcf7dtx_ajax'). A `[^,]+`
# first group stops at that inner comma and the action never gets extracted, which
# silently downgrades a PUBLIC nonce to "unknown" (severity medium instead of high).
# So allow one level of nested parentheses.
NONCE_ACTION_RE = re.compile(
    r"(?:check_ajax_referer|check_admin_referer)\s*\(\s*['\"]([\w-]+)['\"]"
    r"|wp_verify_nonce\s*\((?:[^()]|\([^()]*\))*?,\s*['\"]([\w-]+)['\"]")

# ---------------------------------------------------------------- sensitive ops
SENSITIVE_READ = re.compile(
    r"get_post_meta|get_post_field|->print_element|get_builder_content_for_display"
    r"|->widget_callback|->callback\s*\(|_elementor_data|wp_get_nav_menu_items"
    r"|\bget_posts\s*\(|new\s+WP_Query|get_user_meta|get_userdata"
)
# Expanded write/side-effect sinks. Added the account-takeover & value-granting
# primitives that make missing-authZ CVE-worthy: auth-cookie issuance, password
# set, points/credits, file writes, and direct DB writes.
SENSITIVE_WRITE = re.compile(
    r"update_option|delete_option|update_post_meta|delete_post_meta|update_user_meta|delete_user_meta"
    r"|wp_insert_post|wp_update_post|wp_delete_post|wp_trash_post|wp_set_password"
    r"|wp_update_user|wp_insert_user|wp_create_user|add_role|->set_role|set_user_role"
    r"|wp_set_auth_cookie|wp_set_current_user|wp_clear_auth_cookie"                 # auth/session
    r"|->add_creds|mycred_add|mycred_update_option|->set_prefs"                     # points/credits
    r"|move_uploaded_file|wp_handle_upload|file_put_contents|\bfwrite\s*\("         # file writes
    # WooCommerce order state. Added 2026-08-05: elegro-payment's unauthenticated IPN handler
    # calls $order->update_status('processing') - marking an order PAID - and engine 4 scored the
    # handler as having no sensitive write at all, because the generic '->update(' alternative
    # below needs exactly `update(` and never matches `update_status(`. For a payment plugin the
    # order's status IS the asset, so a money-moving handler read as inert.
    r"|->\s*(?:update_status|payment_complete|add_order_note|set_total|set_status)\s*\("
    r"|\bwc_update_order\s*\(|\bwc_create_order\s*\("                               # WooCommerce
    r"|->\s*(?:insert|update|delete|replace)\s*\(|->query\s*\(\s*['\"]?\s*(?:INSERT|UPDATE|DELETE|REPLACE)"  # direct DB
)

# Dispatchers. A handler whose body neither reads nor writes anything sensitive
# still matters when it hands request data to something that resolves at RUNTIME:
# its blast radius is then whatever ELSE is registered on the site, not what its
# own body says. Found the hard way (2026-07-28, contact-form-7-dynamic-text-extension
# 5.0.6): `wp_ajax_nopriv_wpcf7dtx` -> do_shortcode('[' . $_POST value . ']') was scored
# surface 0.0 and dropped to Tier 3 because _analyze_handler() saw no read/write sink,
# yet unauthenticated callers could execute ANY shortcode registered on the site
# (measured: site admin e-mail via [CF7_bloginfo], and with Code Snippets installed the
# full source of stored snippets plus execution of them at uid=0).
# Deliberately narrow: only dispatchers whose target/argument is variable.
SENSITIVE_DISPATCH = re.compile(
    # do_shortcode() whose argument involves a variable anywhere -- the tag is
    # commonly built as '[' . $value . ']', so anchoring at the open paren misses it.
    # A literal tag ('[rt_banner]') has no $ and is correctly ignored.
    r"\bdo_shortcode\s*\([^()]*\$"
    r"|\bcall_user_func(?:_array)?\s*\(\s*\$"    # call_user_func($var, ...)
    r"|\bapply_filters\s*\(\s*\$"                # runtime-named filter
    r"|\bdo_action\s*\(\s*\$"                    # runtime-named action
    r"|\$\$\w+\s*\("                             # $$var()
)

# ---------------------------------------------------------------- entry points
# The last alternative ('Ns\Class::method') was added 2026-07-29: backupwordpress
# 3.14 registers wp_ajax_nopriv_hm_backdrop_run with the string callback
# 'HM\Backdrop\Server::spawn', and neither `['\"](\w+)['\"]` (no backslash, no colon)
# nor the array forms can match it -- so engine 4 saw ZERO unauthenticated entry
# points in a plugin whose nopriv handler runs call_user_func_array(). It is placed
# last so every existing capture-group index stays where it was.
_H = (r"(?:\[\s*\$this\s*,\s*['\"](\w+)['\"]\s*\]"
      r"|array\s*\(\s*\$this\s*,\s*['\"](\w+)['\"]\s*\)"
      r"|['\"](\w+)['\"]"
      r"|['\"][\w\\]*::(\w+)['\"])")
# `wc_ajax_nopriv_` is WooCommerce's unauthenticated AJAX family, routed by WC_AJAX::do_wc_ajax
# from `?wc-ajax=<action>`. It is exactly as reachable as wp_ajax_nopriv_ and engine 4 - the engine
# whose whole job is unauthenticated access control - could not see any of it until 2026-08-05.
# Found while wiring the entry-point sweep into the pipeline: fluid-checkout registers three
# wc_ajax_nopriv_ handlers (one of them the checkout LOGIN) and both tools reported zero.
NOPRIV_AJAX_RE = re.compile(r"add_action\(\s*['\"]w[pc]_ajax_nopriv_([\w-]+)['\"]\s*,\s*" + _H)
ADMINPOST_NOPRIV_RE = re.compile(r"add_action\(\s*['\"]admin_post_nopriv_([\w-]+)['\"]\s*,\s*" + _H)
# /?wc-api=<class>, dispatched by WC_API::handle_api_requests(). Unauthenticated with no
# 'nopriv' token in the name, so the nopriv patterns above can never match it. This is the
# standard home of payment-gateway IPN/webhook handlers. Added 2026-08-05 after elegro-payment,
# where engine 4 reported "0 access-control candidate(s)" for a handler that lets an
# unauthenticated caller mark any WooCommerce order paid.
WC_API_RE = re.compile(r"add_action\(\s*['\"]woocommerce_api_([\w-]+)['\"]\s*,\s*" + _H)
AUTHED_AJAX_RE = re.compile(r"add_action\(\s*['\"]w[pc]_ajax_(?!nopriv_)([\w-]+)['\"]\s*,\s*" + _H)
UNPROTECTED_ACTION_RE = re.compile(
    r"register_ajax_action\(\s*['\"]([\w-]+)['\"]\s*,\s*" + _H + r"\s*,\s*(false|0|null)\s*\)")
REST_PUBLIC_INLINE_RE = re.compile(
    r"register_rest_route\([^;]*?permission_callback['\"]?\s*=>\s*['\"]__return_true['\"]", re.S)
PERM_TRUE_METHOD_RE = re.compile(
    r"function\s+permission_callback\s*\([^)]*\)\s*\{\s*return\s+true\s*;\s*\}")


def _handler_name(m: re.Match, start: int) -> str:
    # the handler capture groups are the 4 alternatives after the action group
    groups = m.groups()
    for g in groups[start:start + 4]:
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


_THIS_CALL_RE = re.compile(r"\$this->(\w+)\s*\(")
# Plain `foo(...)` calls, so a handler that is only a thin wrapper is not read as empty.
_FUNC_CALL_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*\(")


def _callees(body: str, lookup: dict[str, str]) -> list[str]:
    """Bodies of the functions this one calls and that we can resolve (1 hop)."""
    names = {m.group(1) for m in _THIS_CALL_RE.finditer(body)}
    names |= {m.group(1) for m in _FUNC_CALL_RE.finditer(body)}
    return [lookup[n] for n in names if n in lookup]


def _analyze_handler(body: str, lookup: dict[str, str] | None = None,
                     depth: int = 1) -> tuple[bool, list[str]]:
    """Return (has_sensitive_op, list of op labels). Guard presence checked by caller.

    Follows one hop into resolvable callees, because the sensitive operation is
    routinely in a helper rather than in the registered handler. The CF7-DTX case
    that motivated SENSITIVE_DISPATCH is exactly this shape: the handler body only
    calls wpcf7dtx_get_dynamic(), and the do_shortcode() is inside THAT.
    """
    ops = []
    if SENSITIVE_READ.search(body):
        ops.append("reads/renders post content or meta")
    if SENSITIVE_WRITE.search(body):
        ops.append("writes option/meta/user/post")
    if SENSITIVE_DISPATCH.search(body):
        ops.append("dispatches request data to a runtime-resolved callable/shortcode "
                   "(effect is bounded by what else the site registers, not by this body)")
    if not ops and lookup and depth > 0:
        for callee in _callees(body, lookup):
            hit, sub = _analyze_handler(callee, lookup, depth - 1)
            if hit:
                return True, [f"{s} (via a helper it calls)" for s in sub]
    return (bool(ops), ops)


def _guard_kinds(body: str, lookup: dict[str, str], depth: int = 1) -> set[str]:
    """Which guard KINDS are present (directly or in a 1-hop helper the handler
    calls). Distinguishing kinds is the point: a nonce is NOT authorization for a
    logged-out caller, so nonce-only on a nopriv handler is still a finding."""
    kinds: set[str] = set()
    if CAP_RE.search(body):
        kinds.add("capability")
    if OWNERSHIP_RE.search(body):
        kinds.add("ownership")
    if LOGGEDIN_RE.search(body):
        kinds.add("logged_in")
    if NONCE_RE.search(body):
        kinds.add("nonce")
    if PWPROTECT_RE.search(body):
        kinds.add("post_password")
    if depth > 0:
        for m in _THIS_CALL_RE.finditer(body):
            callee = lookup.get(m.group(1), "")
            if callee:
                kinds |= _guard_kinds(callee, lookup, depth - 1)
    return kinds


def _is_guarded(body: str, lookup: dict[str, str], depth: int = 1) -> bool:
    """Back-compat: any guard at all (used by the REST-read path)."""
    return bool(_guard_kinds(body, lookup, depth))


def _nonce_actions(body: str, lookup: dict[str, str], depth: int = 1) -> set[str]:
    """Nonce action strings the handler verifies (literal args only)."""
    acts: set[str] = set()
    for m in NONCE_ACTION_RE.finditer(body):
        acts.add(m.group(1) or m.group(2))
    if depth > 0:
        for m in _THIS_CALL_RE.finditer(body):
            callee = lookup.get(m.group(1), "")
            if callee:
                acts |= _nonce_actions(callee, lookup, depth - 1)
    return {a for a in acts if a}


def scan_file(path: Path, root: Path, plugin: str, version: str,
              global_funcs: dict[str, str] | None = None,
              created_nonces: set[str] | None = None) -> list[Finding]:
    try:
        text = _strip_php_comments(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    rel = str(path.relative_to(root)).replace("\\", "/")
    funcs = _extract_functions(text)
    lookup = dict(global_funcs or {})
    lookup.update(funcs)  # same-file definitions win
    created_nonces = created_nonces or set()
    findings: list[Finding] = []

    def emit_unauth(action: str, handler: str, line: int, access: str):
        body = lookup.get(handler, "")
        if not body and handler:
            findings.append(Finding(
                plugin=plugin, version=version, file=rel, line=line,
                vuln_class="broken_access_control", engine="authz",
                sink=f"{access}:{action}", source="", code=f"{action} -> {handler}()",
                sanitized=False, guards=[], severity_hint="medium",
                message=f"{access} entry '{action}' -> {handler}() (handler unresolved; review authorization)",
            ))
            return
        has_sensitive, ops = _analyze_handler(body, lookup)
        if not has_sensitive:
            return
        kinds = _guard_kinds(body, lookup)
        # authorization that actually blocks a LOGGED-OUT caller (nonce does NOT):
        effective = kinds & {"capability", "ownership", "logged_in", "post_password"}
        if effective:
            return  # a real authZ check gates unauthenticated access -> OK
        if "nonce" in kinds:
            acts = _nonce_actions(body, lookup)
            public = bool(acts & created_nonces)
            sev = "high" if public else "medium"
            extra = (f" nonce action(s) {sorted(acts & created_nonces)} are minted via "
                     "wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token)."
                     if public else " (verify the nonce is not rendered on a public page).")
            msg = (f"{access} handler {handler}() {', '.join(ops)} guarded ONLY by a nonce. "
                   "For a logged-out caller a WordPress nonce is a shared/public CSRF token, "
                   "NOT authorization — no capability/ownership check." + extra)
        else:
            sev = "high"
            msg = (f"{access} handler {handler}() {', '.join(ops)} with NO authorization guard "
                   "(no capability/ownership/login/nonce). Broken access control.")
        findings.append(Finding(
            plugin=plugin, version=version, file=rel, line=line,
            vuln_class="broken_access_control", engine="authz",
            sink=f"{access}:{action}", source="", code=f"{action} -> {handler}()",
            sanitized=False, guards=sorted(kinds), severity_hint=sev, message=msg,
        ))

    for m in NOPRIV_AJAX_RE.finditer(text):
        emit_unauth(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unauth-ajax")
    for m in ADMINPOST_NOPRIV_RE.finditer(text):
        emit_unauth(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unauth-admin-post")
    for m in WC_API_RE.finditer(text):
        emit_unauth(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unauth-wc-api")
    for m in UNPROTECTED_ACTION_RE.finditer(text):
        emit_unauth(m.group(1), _handler_name(m, 1), _line_of(text, m.start()), "unprotected-ajax")
    # authenticated ajax that WRITES: nonce/login are NOT a privilege boundary
    # (any logged-in user has them) — require capability or ownership.
    for m in AUTHED_AJAX_RE.finditer(text):
        handler = _handler_name(m, 1)
        body = lookup.get(handler, "")
        if body and SENSITIVE_WRITE.search(body):
            kinds = _guard_kinds(body, lookup)
            if not (kinds & {"capability", "ownership"}):
                findings.append(Finding(
                    plugin=plugin, version=version, file=rel,
                    line=_line_of(text, m.start()),
                    vuln_class="broken_access_control", engine="authz",
                    sink=f"authed-ajax:{m.group(1)}", source="", code=f"wp_ajax_{m.group(1)} -> {handler}()",
                    sanitized=False, guards=sorted(kinds), severity_hint="medium",
                    message=(f"Authenticated ajax {handler}() writes state with no capability/ownership check "
                             f"(guards={sorted(kinds) or 'none'}); any logged-in user (subscriber+) can invoke it. "
                             "Possible privilege escalation / broken access control."),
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

# nonce actions minted (rendered) anywhere in the plugin -> obtainable by whoever
# loads that page. If a nopriv handler's only guard is one of these, the nonce is
# a public token (issue #3: nonce-as-public-token).
_CREATE_NONCE_RE = re.compile(r"(?:wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(\s*['\"]([\w-]+)['\"]")


def _created_nonce_actions(root: Path) -> set[str]:
    acts: set[str] = set()
    for php in root.rglob("*.php"):
        if {p.lower() for p in php.parts} & _SKIP:
            continue
        try:
            t = php.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        acts.update(m.group(1) for m in _CREATE_NONCE_RE.finditer(t))
    return acts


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
    created_nonces = _created_nonce_actions(root)
    findings: list[Finding] = []
    for php in root.rglob("*.php"):
        if {p.lower() for p in php.parts} & _SKIP:
            continue
        findings.extend(scan_file(php, root, plugin, version, global_funcs, created_nonces))
    return findings
