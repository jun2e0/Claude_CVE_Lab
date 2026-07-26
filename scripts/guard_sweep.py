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
_RECEIVER = r"(?:\$this|\$\w+|self|static|__CLASS__|[\w\\]+::class|'[\w\\]+'|\"[\w\\]+\")"
REG = re.compile(
    r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)([\w-]+)['\"]\s*,\s*"
    r"(?:array\s*\(\s*" + _RECEIVER + r"\s*,\s*['\"](\w+)['\"]"
    r"|\[\s*" + _RECEIVER + r"\s*,\s*['\"](\w+)['\"]"
    r"|['\"](\w+)['\"])"
)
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

SKIP_DIRS = {"vendor", "node_modules", "tests", "test", "build", "dist"}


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
            lines = php.read_text(encoding="utf-8", errors="replace").splitlines()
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


def reaches_guard(fn: str, funcs: dict, depth: int, seen: set) -> str | None:
    """Return the guard token reached from `fn` within `depth` hops, else None."""
    if depth < 0 or fn in seen:
        return None
    seen.add(fn)
    for _f, _ln, body in funcs.get(fn, []):
        for tok in GUARD_TOKENS:
            if re.search(r"\b" + tok + r"\s*\(", body):
                return tok
        for callee in set(CALL.findall(body)):
            if callee == fn or callee in GUARD_TOKENS:
                continue
            if callee not in funcs:
                continue
            hit = reaches_guard(callee, funcs, depth - 1, seen)
            if hit:
                return f"{callee}() -> {hit}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="plugin directory")
    ap.add_argument("--guards", default="",
                    help="comma-separated custom guard wrappers to treat as guards (G-4)")
    ap.add_argument("--depth", type=int, default=3, help="call hops to follow (default 3)")
    ap.add_argument("--unauth-only", action="store_true",
                    help="only report nopriv entry points (unauthenticated reach)")
    a = ap.parse_args()

    for g in (x.strip() for x in a.guards.split(",")):
        if g:
            GUARD_TOKENS.append(g)

    root = Path(a.root)
    if not root.is_dir():
        print(f"not a directory: {root}")
        return 2

    funcs = index_functions(root)
    guarded: list[tuple[str, str, str]] = []
    open_: list[tuple[str, str, str, int]] = []
    seen_hooks = set()

    for php in php_files(root):
        try:
            text = php.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "add_action" not in text:
            continue
        for m in REG.finditer(text):
            hook = m.group(1) + m.group(2)
            fn = m.group(3) or m.group(4) or m.group(5)
            if (hook, fn) in seen_hooks:
                continue
            seen_hooks.add((hook, fn))
            if a.unauth_only and "nopriv" not in m.group(1):
                continue
            if fn not in funcs:
                open_.append((hook, fn, "HANDLER-NOT-FOUND (dead registration?)", 0))
                continue
            hit = reaches_guard(fn, funcs, a.depth, set())
            if hit:
                guarded.append((hook, fn, hit))
            else:
                f, ln, _ = funcs[fn][0]
                open_.append((hook, fn, str(f.relative_to(root)), ln))

    print(f"# {root.name}: {len(seen_hooks)} entry point(s) scanned "
          f"(depth={a.depth}, custom guards={a.guards or 'none'})")
    print(f"# guarded: {len(guarded)}   NO-GUARD hypotheses: {len(open_)}\n")
    for hook, fn, where, ln in sorted(open_):
        print(f"  [OPEN] {hook:<48} {fn:<30} {where}:{ln}")
    if not open_:
        print("  (none)")
    print("\n# NOTE (G-4): these are hypotheses. Read each body and probe it "
          "dynamically before reporting.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
