"""SUPERSEDED 2026-08-04 — folded into scripts/rt/axes.py as engine 7 (the `nonce` axis).

Kept because round reports link to this path, and because it documents where the axis came
from.  Do NOT extend it: the version in rt/axes.py runs on a better parser (brace-depth
function scoping, REST permission_callback, role-name tests as authorization) and is the one
the pipeline and the coverage gate actually use.
"""

"""Round-4 precision helper (2026-08-01, band 5k-50k, seed 731016).

Three rounds in this band produced exactly one exploitable defect, and it was found by asking a
single question: *a handler is guarded only by a nonce - who can READ that nonce?*  Rounds 1-3
asked that by hand, one plugin at a time.  This asks it mechanically for every target, and also
greps the fail-open guard shapes those rounds turned up.

It reports HYPOTHESES only (protocol G-4): every hit still has to be read and probed.

Usage:
    python scripts/_nonce_provenance_20260801.py <plugin-dir> [<plugin-dir> ...]
"""
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

SKIP_DIR = re.compile(
    r"(^|[\\/])(vendor|freemius|node_modules|jetpack_vendor|\w+_vendor|lib[\\/]tcpdf|appsero|analyst)([\\/]|$)",
    re.I,
)

# ---------------------------------------------------------------- patterns
RE_VERIFY = re.compile(
    r"""(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(""", re.I)
RE_ACTION_LITERAL = re.compile(r"""['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""")
RE_CALL = re.compile(r"""(?:\$this->|self::|static::)?([A-Za-z0-9_]+)\s*\(""")
RE_MINT = re.compile(
    r"""(wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(\s*['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""", re.I)
RE_FUNC = re.compile(r"""^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+([A-Za-z0-9_]+)""")
RE_ADD_ACTION = re.compile(
    r"""add_action\s*\(\s*['"]([a-z0-9_\-]+)['"]\s*,\s*(?:array\s*\(\s*[^,]+,\s*)?['"]?([A-Za-z0-9_]+)""", re.I)
RE_CAP = re.compile(r"""(current_user_can|is_super_admin|user_can)\s*\(""")
RE_ENTRY = re.compile(
    r"""add_action\s*\(\s*['"](wp_ajax_nopriv_[a-z0-9_\-]+|wp_ajax_[a-z0-9_\-]+|admin_post_nopriv_[a-z0-9_\-]+|admin_post_[a-z0-9_\-]+)['"]""",
    re.I)

# Mint contexts, most permissive first.  Reaching a hook in this list means the nonce is printed
# for whoever can reach that hook.
PUBLIC_HOOKS = {
    "wp_enqueue_scripts", "wp_head", "wp_footer", "wp_print_footer_scripts",
    "wp_print_scripts", "template_redirect", "loop_start", "the_content",
}
ANY_LOGGED_IN_HOOKS = {
    # These fire on EVERY admin screen, so any user who can load /wp-admin/profile.php sees them
    # unless the callback screens itself.  That self-screen is exactly what brave-popup-builder
    # 0.8.6 got wrong (round 3).
    "admin_enqueue_scripts", "admin_notices", "admin_head", "admin_print_scripts",
    "admin_print_footer_scripts", "admin_footer", "all_admin_notices", "admin_bar_menu",
}

# Fail-open guard shapes measured in rounds 1-3.
FAIL_OPEN = [
    ("G-1  isset(nonce) && !verify  -> omit the param and the check is skipped",
     re.compile(r"""isset\s*\(\s*\$_(?:POST|GET|REQUEST)\s*\[[^\]]+\]\s*\)\s*&&\s*!\s*(?:wp_verify_nonce|check_ajax_referer)""", re.I)),
    ("PRECEDENCE  !current_user_can(..) && .. ||  -> && binds tighter, cap check goes inert",
     re.compile(r"""!\s*current_user_can\s*\([^)]*\)\s*&&[^;{]*\|\|""", re.I)),
    # NOTE: the first version of this one used [^)]* and therefore could not cross the ')' inside
    # strpos($page, "x") - it silently missed the very line it was written for (brave-popup-builder
    # lib/init.php:100).  Same trap as H-7d.  Keep it paren-tolerant.
    ("G-5  screen check that fails OPEN when the ?page= param is absent",
     re.compile(r"""!\s*empty\s*\(\s*\$\w+\s*\)\s*&&.{0,140}?\breturn\b""", re.I)),
    ("G-6  guard helper returns TRUE on empty input",
     re.compile(r"""if\s*\(\s*(?:empty|!\s*isset)\s*\([^)]*\)\s*\)\s*\{?\s*return\s+(?:true|\\?true)\s*;""", re.I)),
    ("G-6a  guard compares a secret against get_option() -> '' == '' passes on a fresh install",
     re.compile(r"""(?:!=|!==|===|==)\s*get_option\s*\(|get_option\s*\([^)]*\)\s*(?:!=|!==|===|==)""", re.I)),
]
# G-6a fires on any get_option comparison, which is far too noisy (round-4 control: it matched
# `get_option('stylesheet') === $theme->...`).  Only keep lines that also mention something
# secret-shaped, which is what makes the empty-vs-empty compare a security bug.
RE_SECRETISH = re.compile(
    r"""(nonce|token|secret|api[_-]?key|apikey|hash|signature|sig\b|password|passwd|auth|licen[cs]e)""", re.I)


def php_files(root: Path):
    for p in sorted(root.rglob("*.php")):
        rel = str(p.relative_to(root))
        if SKIP_DIR.search(rel):
            continue
        yield p, rel


def enclosing_functions(lines):
    """line index -> name of the function it sits in (best effort, brace-free heuristic)."""
    out, cur = {}, None
    for i, ln in enumerate(lines):
        m = RE_FUNC.match(ln)
        if m:
            cur = m.group(1)
        out[i] = cur
    return out


def scan(root: Path):
    mints = []        # (action, rel, lineno, func)
    verifies = []     # (action, rel, lineno, func)
    hooks = {}        # func -> set(hook)
    entry_funcs = {}  # func -> set(entry action)
    cap_funcs = set()  # funcs that call a capability check
    failopen = []     # (label, rel, lineno, text)
    callers = {}      # callee -> set(caller)

    for path, rel in php_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        fmap = enclosing_functions(lines)

        for i, ln in enumerate(lines):
            for m in RE_MINT.finditer(ln):
                mints.append((m.group(2), rel, i + 1, fmap.get(i)))
            mv = RE_VERIFY.search(ln)
            if mv:
                # The action is NOT in the same argument position for all three functions:
                #   check_ajax_referer('action', 'query_arg')  -> FIRST literal
                #   check_admin_referer('action', 'query_arg') -> FIRST literal
                #   wp_verify_nonce($nonce, 'action')          -> LAST literal
                # The first cut of this script always took the first literal, so wp_verify_nonce
                # calls came out with the *parameter* name ('nonce') as the action and every mint
                # lookup missed.  Caught by the proofreading control.
                lits = RE_ACTION_LITERAL.findall(ln[mv.start():])
                if lits:
                    act = lits[-1] if mv.group(1).lower() == "wp_verify_nonce" else lits[0]
                    verifies.append((act, rel, i + 1, fmap.get(i)))
            for m in RE_ADD_ACTION.finditer(ln):
                hooks.setdefault(m.group(2), set()).add(m.group(1))
            for m in RE_ENTRY.finditer(ln):
                tail = ln[m.end():]
                cb = re.search(r"""['"]?([A-Za-z0-9_]+)['"]?\s*\)?\s*\)?\s*;?\s*$""", tail)
                # callback is the last identifier on the registration line
                ids = re.findall(r"""['"]([A-Za-z0-9_]+)['"]""", tail)
                name = ids[-1] if ids else (cb.group(1) if cb else None)
                if name:
                    entry_funcs.setdefault(name, set()).add(m.group(1))
            if RE_CAP.search(ln) and fmap.get(i):
                cap_funcs.add(fmap[i])

        for label, rx in FAIL_OPEN:
            for i, ln in enumerate(lines):
                if not rx.search(ln):
                    continue
                if label.startswith("G-6a") and not RE_SECRETISH.search(ln):
                    continue  # plain get_option comparison, not a guard
                failopen.append((label, rel, i + 1, ln.strip()[:160]))

        # one-hop call graph: which function calls which (used to inherit a mint's hook context)
        for i, ln in enumerate(lines):
            caller = fmap.get(i)
            if not caller:
                continue
            for m in RE_CALL.finditer(ln):
                callee = m.group(1)
                if callee != caller:
                    callers.setdefault(callee, set()).add(caller)

    return mints, verifies, hooks, entry_funcs, cap_funcs, failopen, callers


def classify(func, hooks, callers=None, _depth=0):
    """Where does this function run?  If it is not hooked itself, inherit from its callers
    (one hop by default, two at most) - a nonce minted inside a render helper is public if the
    renderer that calls it is public.  brave-popup-builder's 'brave-ajax-form-nonce' is exactly
    that shape and the first cut of this script reported it as 'unhooked/inline'."""
    hs = hooks.get(func, set())
    if hs & PUBLIC_HOOKS:
        return "PUBLIC", sorted(hs & PUBLIC_HOOKS)
    if hs & ANY_LOGGED_IN_HOOKS:
        return "ANY-LOGGED-IN?", sorted(hs & ANY_LOGGED_IN_HOOKS)
    if hs:
        return "other-hook", sorted(hs)
    if callers and _depth < 2:
        best = None
        for up in sorted(callers.get(func, set())):
            verdict, uphooks = classify(up, hooks, callers, _depth + 1)
            if verdict == "PUBLIC":
                return "PUBLIC(via " + up + ")", uphooks
            if verdict.startswith("ANY-LOGGED-IN") and best is None:
                best = ("ANY-LOGGED-IN?(via " + up + ")", uphooks)
        if best:
            return best
    return "unhooked/inline", []


def main(argv):
    for arg in argv:
        root = Path(arg)
        if not root.is_dir():
            print(f"=== {arg} MISSING ===")
            continue
        name = root.name
        mints, verifies, hooks, entry_funcs, cap_funcs, failopen, callers = scan(root)
        print(f"=== {name} ===")

        by_action = {}
        for act, rel, lineno, func in mints:
            by_action.setdefault(act, []).append((rel, lineno, func))

        # Which verified actions guard an entry point whose handler never calls a capability check?
        reported = 0
        seen = set()
        for act, rel, lineno, func in verifies:
            if func in cap_funcs:
                continue  # handler does check a capability - not nonce-as-authorization
            entries = entry_funcs.get(func, set())
            key = (act, func)
            if key in seen:
                continue
            seen.add(key)
            sites = by_action.get(act, [])
            verdicts = set()
            detail = []
            for mrel, mline, mfunc in sites:
                verdict, hs = classify(mfunc, hooks, callers)
                verdicts.add(verdict)
                detail.append(f"        minted {mrel}:{mline} in {mfunc or '?'} [{verdict}{' ' + ','.join(hs) if hs else ''}]")
            tag = ("PUBLIC" if any(v.startswith("PUBLIC") for v in verdicts) else
                   "ANY-LOGGED-IN?" if any(v.startswith("ANY-LOGGED-IN") for v in verdicts) else
                   "no-mint-found" if not sites else "gated?")
            entry_note = ("  entry=" + ",".join(sorted(entries))) if entries else ""
            print(f"  [{tag}] action '{act}' verified in {func or '?'}  ({rel}:{lineno}){entry_note}")
            for d in detail:
                print(d)
            if not sites:
                print("        (no wp_create_nonce/wp_nonce_field for this action in-plugin - "
                      "check core/other plugin, or it is unmintable = dead)")
            reported += 1
        if not reported:
            print("  (no nonce-only handler without a capability check)")

        if failopen:
            print("  -- fail-open guard shapes --")
            for label, rel, lineno, snippet in failopen[:12]:
                print(f"     {label}\n        {rel}:{lineno}  {snippet}")
        print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1:])
