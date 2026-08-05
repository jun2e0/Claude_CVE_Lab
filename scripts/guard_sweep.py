#!/usr/bin/env python
"""F-1 guard sweep — enumerate every AJAX/admin-post entry point in a plugin and
report which ones reach NO authorization guard.

Why this exists
---------------
DIAGNOSIS_PROTOCOL.md F-1 says: once you know a gate, enumerate *every* use of it.
Doing that with an ad-hoc regex has now produced three false alarms in a row
(protocol G-4), always for the same reason — the plugin does not call
`current_user_can()` in the handler, it calls its own wrapper:

  R51 vikbooking     custom nonce helper
  R53 link-whisper   Wpil_Base::verify_nonce()  -> 10 bogus "unguarded" handlers
  2026-07-27 easyjobs  Easyjobs_Helper::can_update_options() inside a PRIVATE
                       per-class $this->guard() -- a wrapper around the wrapper

So this tool resolves calls TRANSITIVELY: a handler counts as guarded if it, or
anything it calls (up to --depth hops), contains a guard token. Pass the plugin's
own wrappers with --guards when you know them; the transitive walk finds nested
ones like $this->guard() on its own.

The output is still a HYPOTHESIS, not a finding. Every hit must be (a) read by
hand and (b) probed dynamically before it goes in a report — see G-4.

Usage:
  python scripts/guard_sweep.py platforms/wordpress/plugins/<slug>
  python scripts/guard_sweep.py <path> --guards can_update_options,verified_request
  python scripts/guard_sweep.py <path> --unauth-only     # nopriv/open entry points
  python scripts/guard_sweep.py <path> --unauth-only --sensitive   # + does it reach a
                                                        # credential/hash/backup? (§H-7)
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# The callback may be array($this,'m') / [$this,'m'] / array('Some_Class','m') /
# ['Some_Class','m'] / 'plain_function'. For the 2-element forms the METHOD is the
# SECOND element — matching the first one silently mis-resolves every static
# registration to a class name (seen as HANDLER-NOT-FOUND on
# ['Moove_Activity_Controller','...'] and ['CFGP_Library','...']).
# The receiver may be a PROPERTY CHAIN, e.g.
#   array( $this->integrations->elementor_form_integration, 'ajax_selector' )
# (siteground-email-marketing, 2026-07-27). Without `(?:->\w+)*` the regex matched
# "$this" and then demanded a comma, so every chained registration was silently
# dropped -- the sweep printed "0 entry points scanned" for a plugin with 10 AJAX
# handlers, which reads as "nothing here" instead of "I could not see it".
# The leading `&` matters: `add_action('wp_ajax_x', [&$this, 'handler'])` is common
# (backup-backup registers all 16 of its handlers that way) and without `&?` the
# whole plugin came back as "0 entry points scanned" - another silent zero.
# `new Some_Controller()` as the receiver is common in REST registrations
# ([ new SiteController(), 'get_sites' ]); without it the callback silently fails to
# resolve and the route is reported with whatever callback the regex finds next.
_RECEIVER = (r"(?:&?\$this(?:->\w+)*|&?\$\w+(?:->\w+)*|self|static|__CLASS__"
             r"|new\s+[\w\\]+\s*\([^()]*\)"
             r"|[\w\\]+::class|'[\w\\]+'|\"[\w\\]+\")")
# A namespaced plugin registers its callback as a CONCATENATION, not a plain string:
#   add_action( 'admin_post_adstxt-save', __NAMESPACE__ . '\save' );
# and sometimes as a fully-qualified literal, 'Adstxt\\save'. Neither matched the
# plain-string alternative below, so 2026-07-29 the sweep printed
# "ads-txt: 0 entry point(s) scanned" for a plugin with 3 wp_ajax_ + 2 admin_post_
# registrations — a silent zero (rule 0-b), the worst failure mode for this tool.
# index_functions() keys on the BARE function name, so capturing the last segment is
# exactly what resolves.
_NS_CALLBACK = (r"(?:__NAMESPACE__|['\"][\w\\]*['\"])\s*\.\s*['\"]\\?(\w+)['\"]"  # __NAMESPACE__ . '\fn'
                r"|['\"][\w\\]*\\(\w+)['\"]")                                     # 'Ns\fn' / '\Ns\Sub\fn'
# `wc_ajax_` / `wc_ajax_nopriv_` are WooCommerce's own AJAX family, routed by WC_AJAX::do_wc_ajax
# from `?wc-ajax=<action>`. They are ordinary unauthenticated/authenticated entry points and this
# sweep was blind to all of them until 2026-08-05: fluid-checkout registers ten, three of them
# nopriv (including its checkout LOGIN handler), and the sweep printed "0 entry point(s) scanned"
# - a silent zero (rule 0-b) on a plugin whose entry points we had already read by hand.
# nopriv must stay ordered before the bare prefix, like the wp_ajax_ pair, or the shorter
# alternative wins and every nopriv route is misfiled as authenticated.
REG = re.compile(
    r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|wc_ajax_nopriv_|wc_ajax_|"
    r"woocommerce_api_|"
    r"admin_post_nopriv_|admin_post_)([\w-]+)['\"]\s*,\s*"
    r"(?:array\s*\(\s*" + _RECEIVER + r"\s*,\s*['\"](\w+)['\"]"
    r"|\[\s*" + _RECEIVER + r"\s*,\s*['\"](\w+)['\"]"
    r"|" + _NS_CALLBACK +
    r"|['\"](\w+)['\"]"
    # 'HM\Backdrop\Server::spawn' / 'HM_Backdrop_Server::spawn' -- a static-method
    # callback. Added 2026-07-29: backupwordpress 3.14 registers its only nopriv
    # entry point this way, and because neither the namespaced-function nor the
    # bare-name alternative can match a string containing '::', the sweep reported
    # "NO-GUARD hypotheses: 0" for a plugin that has an unauthenticated
    # call_user_func_array() endpoint. Silent zero (rule 0-b). This alternative is
    # LAST on purpose: no earlier one can match a '::' string, so appending it keeps
    # every existing group index stable.
    r"|['\"][\w\\]*::(\w+)['\"])"
)
# REST routes were invisible to this sweep until 2026-07-27, even though the
# woo-rede confirmed finding of that same day WAS a REST route
# (permission_callback => '__return_true'). Parse the registration and the
# following lines, since the args array is almost always multi-line.
REST = re.compile(r"register_rest_route\s*\(", re.I)
# The receiver alternative must stay INSIDE array(...)/[...]: _RECEIVER also matches a
# bare quoted string (for array('Cls','method')), so making it optional let it swallow a
# plain 'my_callback' and capture the NEXT quoted token instead - which is literally
# "permission_callback". Measured 2026-07-28 on kubio: every REST route came back as
# callback=permission_callback -> HANDLER-NOT-FOUND -> 42 bogus [OPEN] rows on routes that
# are in fact gated by current_user_can('edit_theme_options'). False alarms on that scale
# bury the real ones, so order the alternatives instead of making the group optional.
REST_CB = re.compile(
    r"['\"]callback['\"]\s*=>\s*(?:"
    r"(?:array\s*\(|\[)\s*" + _RECEIVER + r"\s*,\s*['\"](\w+)['\"]"   # array($this,'m') / ['Cls','m']
    r"|['\"](\w+)['\"]"                                               # 'plain_function'
    r")")


def _rest_cb_name(m) -> str:
    """REST_CB has two capture slots (array-receiver form, plain-string form)."""
    return m.group(1) or m.group(2)
REST_PERM = re.compile(r"['\"]permission_callback['\"]\s*=>\s*(.+?)[,\n]", re.S)
REST_NS = re.compile(r"register_rest_route\s*\(\s*([^,]+),\s*([^,]+),")

# Closure callbacks cannot be resolved by name. Count them and SAY SO rather than
# dropping them, so the total never implies coverage the sweep does not have.
REG_CLOSURE = re.compile(
    r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|wc_ajax_nopriv_|wc_ajax_|"
    r"woocommerce_api_|"
    r"admin_post_nopriv_|admin_post_)([\w-]+)['\"]\s*,\s*"
    r"(?:static\s+)?function\s*\(")

# Prefixes that carry NO 'nopriv' token yet are always reachable unauthenticated, so
# `"nopriv" in prefix` misfiles them as authenticated.
#
# `woocommerce_api_<lowercased class>` is fired by WC_API::handle_api_requests() for
# /?wc-api=<class>, with no login, nonce or capability of any kind - it is where payment
# gateways put their IPN/webhook handlers, i.e. exactly where payment bypasses live.
# Added 2026-08-05 after elegro-payment: the sweep reported "0 entry point(s)" for a
# plugin whose /?wc-api=wc_elegro_payment handler lets an unauthenticated caller mark
# any WooCommerce order paid. Silent zero (rule 0-b) on the round's only confirmed
# finding - had the sweep been trusted, the plugin would have closed as having nothing
# to read.
UNAUTH_PREFIXES = ("woocommerce_api_",)


def _is_unauth(prefix: str) -> bool:
    """Is this registration prefix reachable without authentication?"""
    return "nopriv" in prefix or prefix in UNAUTH_PREFIXES

FUNC = re.compile(r"function\s+(\w+)\s*\(")
# calls we should follow: $this->foo(, self::foo(, Some_Class::foo(, plain foo(
CALL = re.compile(r"(?:\$this->|self::|static::|[A-Za-z_][\w\\]*::)?([a-zA-Z_]\w*)\s*\(")

# Real WordPress authorization primitives. A handler that reaches one of these is
# "guarded" for sweep purposes -- whether the check is CORRECT is a manual call
# (see G-1: isset($_POST['nonce']) is not a nonce check).
# NOTE: wp_die() is deliberately NOT here. It is the standard terminator of a WP
# AJAX handler, not an authorization check — including it marked ~every handler
# "guarded" and produced silent FALSE NEGATIVES, which is far worse for a security
# sweep than the false alarms G-4 warns about.
GUARD_TOKENS = [
    "current_user_can", "user_can", "is_super_admin", "map_meta_cap",
    "check_ajax_referer", "check_admin_referer", "wp_verify_nonce",
    "is_user_logged_in", "auth_redirect",
]

# ...but for a LOGGED-OUT caller these three are not authorization at all, they are
# CSRF tokens (§G-2). If the nonce is minted on a public page the attacker just reads
# it. Counting them as "guarded" on a nopriv entry point is a silent false negative:
# 2026-07-28 this sweep reported contact-form-7-dynamic-text-extension as
# "guarded: 2  NO-GUARD: 0" for the very handler that turned out to be an
# unauthenticated arbitrary-shortcode primitive. So nopriv + nonce-only gets its own
# bucket - still not a verdict, but it stops the sweep from saying "nothing here".
NONCE_TOKENS = {"check_ajax_referer", "check_admin_referer", "wp_verify_nonce"}


# A named permission_callback is not automatically a gate. woo-razorpay 4.8.7 registers
# seven public 1CC REST routes with permission_callback => 'checkAuthCredentials', and that
# function is, in full, `return true;` (includes/api/auth.php:10-13). Treating the mere
# PRESENCE of a callback as a guard printed "[guarded] REST .../order create" for a route
# any anonymous caller can hit — a false negative dressed up as a verdict. Resolve the name
# and look at the body: an unconditional `return true` is '__return_true' spelled longhand.
_PERM_NAME = re.compile(r"^(?:array\s*\(|\[)?\s*(?:[^,]+,\s*)?['\"](\w+)['\"]")
_BODY_RETURNS_TRUE = re.compile(r"\{\s*return\s+\\?true\s*;\s*\}?\s*$", re.S)


def perm_callback_is_open(perm_txt: str, funcs: dict) -> bool:
    """True when the permission_callback provably lets everyone through."""
    if "__return_true" in perm_txt:
        return True
    m = _PERM_NAME.match(perm_txt.strip())
    if not m:
        return False
    for _f, _ln, body in funcs.get(m.group(1), []):
        if _BODY_RETURNS_TRUE.search(body.strip()):
            return True
    return False


def _terminal_token(hit: str) -> str:
    """reaches_guard() returns either a token or 'helper() -> token'."""
    return hit.rsplit("-> ", 1)[-1].strip() if hit else ""

# --- §H-7: does the handler reach a SENSITIVE OBJECT? -----------------------
# Patchstack accepts Broken Access Control only when it reaches "significant or
# sensitive objects - e.g. API keys or secrets (with demonstrated impact),
# password hashes, or backup / SQL files". An unauthenticated write is not enough.
# These patterns are a SIGHT, not a verdict: they say "this handler touches
# something that could qualify, go read it", and the qualifier (demonstrated
# impact) is always a manual call.
# Single definition, shared with engine 7 (rt/axes.py). It decides VENUE - whether a BAC
# finding clears Patchstack's 'significant or sensitive objects' condition - so it is the
# last thing that should exist in two copies drifting apart.
from rt.sensitive import SENSITIVE_PATTERNS, SENSITIVE_RE  # noqa: F401,E402


SKIP_DIRS = {"vendor", "node_modules", "tests", "test", "build", "dist"}



# scanner.py has skipped commented-out lines since day one; this tool did not, so
# it happily indexed a function that is entirely commented out and reported the
# dead registration above it as a live unauthenticated entry point:
#   chatbot/functions.php:1617-1636
#     // add_action('wp_ajax_nopriv_qcld_wb_chatbot_checkout_user_login', ...);
#     // function qcld_wb_chatbot_checkout_user_login(){ ... wp_signon(...) ... }
# which the sweep surfaced as "nopriv login handler reaching password/auth
# material". That is the same mistake I made by hand earlier with a commented-out
# wp_ajax_nopriv_cuw_ajax - now the tool makes it too, at scale.
_LINE_COMMENT = re.compile(r"^\s*(?://|#)")


def strip_comments(text: str) -> str:
    """Blank out // and # line comments and /* */ blocks, preserving line numbers."""
    out = []
    for line in text.splitlines():
        out.append("" if _LINE_COMMENT.match(line) else line)
    text = "\n".join(out)
    # block comments: replace with the same number of newlines so lines still line up
    return re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)


def php_files(root: Path):
    for p in root.rglob("*.php"):
        if {x.lower() for x in p.parts} & SKIP_DIRS:
            continue
        yield p


def index_functions(root: Path) -> dict[str, list[tuple[Path, int, str]]]:
    """name -> [(file, line, body)] for every function/method in the tree.

    Names are not class-qualified on purpose: a plugin can define the same helper
    name twice, and for a *sweep* it is safer to over-match (call it guarded) than
    to raise a false alarm."""
    out: dict[str, list[tuple[Path, int, str]]] = {}
    for php in php_files(root):
        try:
            lines = strip_comments(php.read_text(encoding="utf-8", errors="replace")).splitlines()
        except Exception:
            continue
        for i, ln in enumerate(lines):
            m = FUNC.search(ln)
            if not m:
                continue
            depth, started, body = 0, False, []
            for j in range(i, min(i + 600, len(lines))):
                body.append(lines[j])
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    started = True
                if started and depth <= 0:
                    break
            out.setdefault(m.group(1), []).append((php, i + 1, "\n".join(body)))
    return out


def walk(fn: str, funcs: dict, depth: int, skip=()):
    """Breadth-first walk of the call graph from `fn`, yielding (name, path) nearest-first.

    BFS with SORTED expansion, for the reason spelled out in rt/axes.py's _walk(): the recursive
    version of these three walkers shared one `seen` set across a depth-limited DFS over
    `set(CALL.findall(body))`, so a helper first reached down a long branch was marked seen, thrown
    away by the depth cutoff, and then never revisited from a shorter path that was inside the
    budget.  Set iteration order decided which happened, i.e. PYTHONHASHSEED did.  Measured on the
    sibling implementation in axes.py: 9 of 120 plugins answered differently under two hash seeds,
    and the worst case reported ten capability-checked handlers as unguarded.  This tool decides
    VENUE (whether a BAC finding clears Patchstack's sensitive-object bar), so a walker that
    changes its mind between runs is not acceptable here either.
    """
    if not fn:
        return
    seen = {fn}
    frontier = [(fn, ())]
    for _ in range(depth + 1):
        yield from frontier
        nxt = []
        for f, path in frontier:
            callees = set()
            for _f, _ln, body in funcs.get(f, []):
                callees |= set(CALL.findall(body))
            for callee in sorted(callees):
                if callee == f or callee in skip or callee not in funcs or callee in seen:
                    continue
                seen.add(callee)
                nxt.append((callee, path + (callee,)))
        if not nxt:
            return
        frontier = nxt


def _chain(path: tuple, label: str) -> str:
    return " -> ".join([p + "()" for p in path] + [label])


def reaches_guard(fn: str, funcs: dict, depth: int, seen: set = None,
                  tokens: list | None = None) -> str | None:
    """Return the guard token reached from `fn` within `depth` hops, else None.

    `tokens` lets a caller add the plugin's own guard wrappers (G-4) without mutating the module
    global, which matters now that the pipeline calls this in a loop over many plugins.
    """
    toks = GUARD_TOKENS if tokens is None else tokens
    for f, path in walk(fn, funcs, depth, skip=toks):
        for _f, _ln, body in funcs.get(f, []):
            for tok in toks:
                if re.search(r"\b" + tok + r"\s*\(", body):
                    return _chain(path, tok)
    return None


# Custom auth helpers that do NOT use a WordPress primitive are invisible to
# GUARD_TOKENS by construction: coschedule's valid_token() compares $this->token
# === $token, wp-malware-removal's verify_wpmr_nonce() checks its own handshake
# array. Both were reported "NO GUARD" and both are fine. G-4 says to find the
# wrapper first and pass --guards; in practice (three misses in one round) that
# step gets skipped, so surface the candidates automatically instead.
GUARDISH = re.compile(r"(?:valid|verify|check|auth|permission|allow|can_|nonce|token)", re.I)


def guardish_calls(fn: str, funcs: dict, depth: int, seen: set = None) -> list[str]:
    """Names called from `fn` that LOOK like the plugin's own auth helper."""
    return [f for f, path in walk(fn, funcs, depth, skip=GUARD_TOKENS)
            if path and GUARDISH.search(f)]


def reaches_sensitive(fn: str, funcs: dict, depth: int, seen: set = None) -> str | None:
    """Return a label for the sensitive object reached from `fn`, else None.

    Same transitive walk as reaches_guard() -- the credential read is usually one
    or two hops away from the handler (handler -> get_settings() -> get_option)."""
    for f, path in walk(fn, funcs, depth):
        for _f, _ln, body in funcs.get(f, []):
            for rx, label in SENSITIVE_RE:
                if rx.search(body):
                    return _chain(path, label)
    return None


def sweep_tree(root, guards=(), depth: int = 3, unauth_only: bool = False,
               sensitive: bool = True) -> dict:
    """Enumerate entry points and return the result as data (no printing).

    Extracted from main() on 2026-08-05 so the pipeline can run this on EVERY target instead of
    it being a command someone has to remember.  It was prescribed in four places in
    DIAGNOSIS_PROTOCOL.md as the mandatory fallback for zero-candidate targets, and it was wired
    into nothing: the round gate marked such targets OK because they had no open candidates, which
    a target with no candidates trivially satisfies.  Ten of twenty targets passed that way in the
    2026-08-04b round.  This is the same failure that left the round-4/5 axes unused for two
    months, and it gets the same fix.

    Returns {entry_points, guarded, open, nonce_only, sensitive, suspects}.
    """
    root = Path(root)
    # Custom guards are applied LOCALLY.  main() used to append them to the module-level
    # GUARD_TOKENS, which is harmless in a one-shot CLI and a cross-contamination bug in a loop:
    # plugin A's custom wrapper would go on counting as a guard for plugins B..Z.
    tokens = list(GUARD_TOKENS) + [g for g in (x.strip() for x in guards) if g]

    funcs = index_functions(root)
    guarded: list[tuple[str, str, str]] = []
    nonce_gated: list[tuple[str, str, str, str, int]] = []
    open_: list[tuple[str, str, str, int]] = []
    sensitive_hits: list[tuple[str, str, str, bool]] = []
    closures: list[tuple[str, str, int]] = []
    seen_hooks = set()

    for php in php_files(root):
        try:
            text = strip_comments(php.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue

        # --- REST routes (added 2026-07-27; the woo-rede finding was one) ------
        for rm in REST.finditer(text):
            # Stop at the NEXT register_rest_route(): a fixed 900-char window spans
            # 3-4 route definitions in a compact file, so route A was routinely parsed
            # with route B's callback and permission_callback. Measured 2026-07-28 on
            # themegrill-demo-importer, where the public GET /data route was reported
            # with the NEXT route's `install` callback - i.e. the sweep said an
            # unauthenticated caller could reach the demo importer, which is false
            # (/install carries permission_callback => current_user_can('install_themes')).
            nxt = REST.search(text, rm.end())
            end = min(nxt.start(), rm.start() + 900) if nxt else rm.start() + 900
            chunk = text[rm.start():end]                  # args array is multi-line
            cb = REST_CB.search(chunk)
            perm = REST_PERM.search(chunk)
            if not cb:
                continue
            fn = _rest_cb_name(cb)
            ns = REST_NS.search(chunk)
            route = (ns.group(1).strip() + " " + ns.group(2).strip()) if ns else "?"
            route = re.sub(r"['\"]", "", route)[:46]
            perm_txt = (perm.group(1).strip().rstrip(")").strip() if perm else "(none)")
            is_open = perm_txt == "(none)" or perm_callback_is_open(perm_txt, funcs)
            hook = f"REST {route}"
            if (hook, fn) in seen_hooks:
                continue
            seen_hooks.add((hook, fn))
            if unauth_only and not is_open:
                continue
            if fn not in funcs:
                open_.append((hook, fn, "HANDLER-NOT-FOUND (dead registration?)", 0))
                continue
            # For REST, permission_callback IS the guard; __return_true means none.
            hit = None if is_open else f"permission_callback={perm_txt[:40]}"
            if sensitive:
                s = reaches_sensitive(fn, funcs, depth)
                if s:
                    sensitive_hits.append((hook, fn, s, bool(hit)))
            if hit:
                guarded.append((hook, fn, hit))
            else:
                f, ln, _b = funcs[fn][0]
                open_.append((hook, fn, str(f.relative_to(root)), ln))

        if "add_action" not in text:
            continue
        for cm in REG_CLOSURE.finditer(text):
            hook = cm.group(1) + cm.group(2)
            if (hook, "<closure>") in seen_hooks:
                continue
            seen_hooks.add((hook, "<closure>"))
            if unauth_only and not _is_unauth(cm.group(1)):
                continue
            closures.append((hook, str(php.relative_to(root)),
                             text[:cm.start()].count("\n") + 1))
        for m in REG.finditer(text):
            hook = m.group(1) + m.group(2)
            # groups: 3=array(recv,'m')  4=[recv,'m']  5,6=namespaced concat/literal
            #         7=plain            8='Ns\Class::method' static callback
            fn = (m.group(3) or m.group(4) or m.group(5) or m.group(6)
                  or m.group(7) or m.group(8))
            if (hook, fn) in seen_hooks:
                continue
            seen_hooks.add((hook, fn))
            if unauth_only and not _is_unauth(m.group(1)):
                continue
            if fn not in funcs:
                open_.append((hook, fn, "HANDLER-NOT-FOUND (dead registration?)", 0))
                continue
            hit = reaches_guard(fn, funcs, depth, tokens=tokens)
            # nopriv + nonce-only is NOT authorization (§G-2) - bucket it separately.
            # Keyed on the PREFIX, not the whole hook: woocommerce_api_ carries no
            # 'nopriv' token but is just as unauthenticated (see UNAUTH_PREFIXES).
            nonce_only = (bool(hit) and _is_unauth(m.group(1))
                          and _terminal_token(hit) in NONCE_TOKENS)
            sens = reaches_sensitive(fn, funcs, depth) if sensitive else None
            if sens:
                sensitive_hits.append((hook, fn, sens, bool(hit) and not nonce_only))
            if nonce_only:
                f, ln, _ = funcs[fn][0]
                nonce_gated.append((hook, fn, _terminal_token(hit),
                                    str(f.relative_to(root)), ln))
            elif hit:
                guarded.append((hook, fn, hit))
            else:
                f, ln, _ = funcs[fn][0]
                open_.append((hook, fn, str(f.relative_to(root)), ln))

    # G-4 assist: name the plugin's own auth helpers instead of waiting to be asked.
    suspects: dict[str, set] = {}
    for hook, fn, _w, _l in open_:
        for c in set(guardish_calls(fn, funcs, depth)):
            suspects.setdefault(c, set()).add(fn)

    return {
        "root": root,
        "entry_points": len(seen_hooks),
        "guarded": guarded,
        "open": open_,
        "nonce_only": nonce_gated,
        "sensitive": sensitive_hits,
        "suspects": suspects,
        "closures": closures,
        "depth": depth,
    }


def print_sweep(res: dict, guards: str = "", sensitive: bool = True) -> None:
    """The CLI presentation of sweep_tree()'s result."""
    root = res["root"]
    open_, nonce_gated = res["open"], res["nonce_only"]
    print(f"# {root.name}: {res['entry_points']} entry point(s) scanned "
          f"(depth={res['depth']}, custom guards={guards or 'none'})")
    print(f"# guarded: {len(res['guarded'])}   NO-GUARD hypotheses: {len(open_)}"
          f"   nopriv+nonce-only: {len(nonce_gated)}\n")
    for hook, fn, where, ln in sorted(open_):
        print(f"  [OPEN] {hook:<48} {fn:<30} {where}:{ln}")
    if not open_:
        print("  (none)")

    if nonce_gated:
        print("\n# ⚠ G-2: these are UNAUTHENTICATED entry points whose only guard is a NONCE.")
        print("#   For a logged-out caller a nonce is a CSRF token, not authorization. Decide it")
        print("#   by where the nonce is MINTED: grep the action string, and if wp_create_nonce/")
        print("#   wp_nonce_field for it runs on wp_enqueue_scripts (a public page), the token is")
        print("#   public and this entry point is effectively UNGUARDED.")
        for hook, fn, tok, where, ln in sorted(nonce_gated):
            print(f"  [NONCE-ONLY] {hook:<42} {fn:<28} {tok}  {where}:{ln}")

    if res["suspects"]:
        print("\n# ⚠ G-4: these OPEN handlers call functions that look like the plugin's OWN")
        print("#   auth helper. A custom check that uses no WordPress primitive is invisible")
        print("#   to GUARD_TOKENS, so 'NO GUARD' above may be wrong. Read them, then re-run")
        print(f"#   with --guards {','.join(sorted(res['suspects']))}")
        for c, fns in sorted(res["suspects"].items()):
            print(f"     {c:<32} called by: {', '.join(sorted(fns))[:70]}")

    if sensitive:
        hits = res["sensitive"]
        unguarded_sens = [x for x in hits if not x[3]]
        print(f"\n# sensitive-object reach (§H-7): {len(hits)} entry point(s), "
              f"{len(unguarded_sens)} of them with NO guard")
        for hook, fn, label, was_guarded in sorted(hits):
            tag = "guarded" if was_guarded else "*** NO GUARD ***"
            print(f"  [{tag}] {hook:<44} {fn:<28} reaches: {label}")
        if not hits:
            print("  (none)")
        print("# An unguarded entry point reaching a credential/hash/backup is the "
              "shape Patchstack accepts as BAC.\n# The qualifier 'with demonstrated "
              "impact' is still a MANUAL call - read it and prove the leak.")
    print("\n# NOTE (G-4): these are hypotheses. Read each body and probe it "
          "dynamically before reporting.")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="plugin directory")
    ap.add_argument("--guards", default="",
                    help="comma-separated custom guard wrappers to treat as guards (G-4)")
    ap.add_argument("--depth", type=int, default=3, help="call hops to follow (default 3)")
    ap.add_argument("--unauth-only", action="store_true",
                    help="only report nopriv entry points (unauthenticated reach)")
    ap.add_argument("--sensitive", action="store_true",
                    help="also report which entry points reach a sensitive object "
                         "(API key/secret, password hash, backup/SQL) -- the H-7 "
                         "criterion that decides whether a BAC is VDP-eligible")
    a = ap.parse_args()

    root = Path(a.root)
    if not root.is_dir():
        print(f"not a directory: {root}")
        return 2

    res = sweep_tree(root, guards=a.guards.split(","), depth=a.depth,
                     unauth_only=a.unauth_only, sensitive=a.sensitive)
    print_sweep(res, guards=a.guards, sensitive=a.sensitive)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
