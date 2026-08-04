"""SUPERSEDED 2026-08-04 — folded into scripts/rt/axes.py as engine 7 (the `nonce` axis).

Kept because round reports link to this path, and because it documents where the axis came
from.  Do NOT extend it: the version in rt/axes.py runs on a better parser (brace-depth
function scoping, REST permission_callback, role-name tests as authorization) and is the one
the pipeline and the coverage gate actually use.

Do NOT trust its output either, even for a quick comparison: its writes_of()/has_cap() still
carry the shared-`seen` DFS bug fixed in rt/axes.py on 2026-08-05, so the same plugin can get a
different answer on a different run (9 of 120 plugins disagreed with themselves between two
PYTHONHASHSEEDs).  See rt/axes.py::_walk.
"""

"""Round-5 precision helper (2026-08-02, band 5k-50k, seed 731017).

Round 4 mechanised "this handler is nonce-only - who can READ that nonce?".  It worked: it put the
round's only confirmed finding at the top of the list.  But both hits it produced were READ-only,
which is why neither cleared the VDP bar.  So this adds the second axis the round-4 report asked
for: **what does the handler behind that nonce WRITE?**

Two axes, and only their intersection is interesting:

  reachability : who can obtain the guard?   PUBLIC > ANY-LOGGED-IN? > gated
  write power  : what does the handler do?   CRITICAL > HIGH > MED > DISPATCH > (read-only)

Also fixes a gap in the round-4 version: it only walked handlers that *verify* a nonce, so a handler
with NO guard at all (gallery-lightbox-slider's glg_hide_notify) never appeared.  Those are now
reported as [NO-GUARD], which is strictly worse than a leaked nonce.

Reports HYPOTHESES only (protocol G-4): every hit still has to be read and probed.

Usage:
    python scripts/_nonce_write_axis_20260802.py <plugin-dir> [<plugin-dir> ...]
"""
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

SKIP_DIR = re.compile(
    r"(^|[\\/])(vendor|freemius|node_modules|jetpack_vendor|\w+_vendor|lib[\\/]tcpdf|appsero|analyst)([\\/]|$)",
    re.I,
)

RE_VERIFY = re.compile(r"""(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(""", re.I)
RE_LIT = re.compile(r"""['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""")
RE_MINT = re.compile(
    r"""(wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(\s*['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""", re.I)
RE_FUNC = re.compile(r"""^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+([A-Za-z0-9_]+)""")
RE_ADD_ACTION = re.compile(
    r"""add_action\s*\(\s*['"]([a-z0-9_\-]+)['"]\s*,\s*(?:array\s*\(\s*[^,]+,\s*)?['"]?([A-Za-z0-9_]+)""", re.I)
RE_CAP = re.compile(r"""(current_user_can|is_super_admin|user_can)\s*\(""")
RE_ENTRY = re.compile(
    r"""add_action\s*\(\s*['"]((?:wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)[a-z0-9_\-]+)['"]""", re.I)
RE_CALL = re.compile(r"""(?:\$this->|self::|static::)?([A-Za-z0-9_]+)\s*\(""")

PUBLIC_HOOKS = {"wp_enqueue_scripts", "wp_head", "wp_footer", "wp_print_footer_scripts",
                "wp_print_scripts", "template_redirect", "loop_start", "the_content"}
ANY_LOGGED_IN_HOOKS = {"admin_enqueue_scripts", "admin_notices", "admin_head", "admin_print_scripts",
                       "admin_print_footer_scripts", "admin_footer", "all_admin_notices", "admin_bar_menu"}

# ---------------------------------------------------------------- the write axis
# Ordered worst-first.  These are the §H-7-0 accepted-type shapes, i.e. the writes that can turn a
# missing-authorization defect into something a VDP will actually take.
WRITE_SINKS = [
    ("CRITICAL", "privilege / auth / code", re.compile(
        r"""(wp_insert_user|->\s*set_role|->\s*add_cap|grant_super_admin|wp_set_auth_cookie|"""
        r"""wp_set_current_user|activate_plugin|Plugin_Upgrader|switch_theme|install_plugin)\s*\(""", re.I)),
    ("CRITICAL", "arbitrary option NAME", re.compile(
        r"""(?:update_option|add_option|delete_option)\s*\(\s*\$""", re.I)),
    ("HIGH", "content / user write", re.compile(
        r"""(wp_insert_post|wp_update_post|wp_delete_post|wp_update_user|wp_delete_user|"""
        r"""update_user_meta|delete_user_meta|wp_insert_term|wp_delete_term)\s*\(""", re.I)),
    ("HIGH", "file write / delete", re.compile(
        r"""(move_uploaded_file|wp_handle_upload|wp_handle_sideload|media_handle_\w+|wp_upload_bits|"""
        r"""file_put_contents|unlink|wp_delete_file|rmdir|download_url)\s*\(""", re.I)),
    ("HIGH", "direct SQL write", re.compile(
        r"""\$wpdb\s*->\s*(query|insert|update|replace|delete)\s*\(""", re.I)),
    ("MED", "fixed option / meta write", re.compile(
        r"""(?:update_option|add_option|delete_option)\s*\(\s*['"]|"""
        r"""(update_post_meta|delete_post_meta|add_post_meta|set_transient)\s*\(""", re.I)),
    ("DISPATCH", "runtime-decided call", re.compile(
        r"""(do_shortcode|call_user_func|call_user_func_array)\s*\(\s*['"]?\s*[\$'\[]|"""
        r"""(?:apply_filters|do_action)\s*\(\s*\$""", re.I)),
]
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MED": 2, "DISPATCH": 3}
REACH_ORDER = {"NO-GUARD": 0, "PUBLIC": 1, "ANY-LOGGED-IN?": 2, "gated?": 3, "no-mint-found": 4}


def php_files(root):
    for p in sorted(root.rglob("*.php")):
        rel = str(p.relative_to(root))
        if not SKIP_DIR.search(rel):
            yield p, rel


def scan(root):
    st = {"mints": [], "verifies": [], "hooks": {}, "entries": {}, "caps": set(),
          "callers": {}, "bodies": {}}
    for path, rel in php_files(root):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        cur = None
        for i, ln in enumerate(lines):
            m = RE_FUNC.match(ln)
            if m:
                cur = m.group(1)
            if cur:
                st["bodies"].setdefault(cur, []).append((rel, i + 1, ln))
            for mm in RE_MINT.finditer(ln):
                st["mints"].append((mm.group(2), rel, i + 1, cur))
            mv = RE_VERIFY.search(ln)
            if mv:
                lits = RE_LIT.findall(ln[mv.start():])
                if lits:
                    act = lits[-1] if mv.group(1).lower() == "wp_verify_nonce" else lits[0]
                    st["verifies"].append((act, rel, i + 1, cur))
            for mm in RE_ADD_ACTION.finditer(ln):
                st["hooks"].setdefault(mm.group(2), set()).add(mm.group(1))
            for mm in RE_ENTRY.finditer(ln):
                ids = re.findall(r"""['"]([A-Za-z0-9_]+)['"]""", ln[mm.end():])
                if ids:
                    st["entries"].setdefault(ids[-1], set()).add(mm.group(1))
            if RE_CAP.search(ln) and cur:
                st["caps"].add(cur)
            if cur:
                for mm in RE_CALL.finditer(ln):
                    if mm.group(1) != cur:
                        st["callers"].setdefault(mm.group(1), set()).add(cur)
    return st


def classify_reach(func, hooks, callers, depth=0):
    hs = hooks.get(func, set())
    if hs & PUBLIC_HOOKS:
        return "PUBLIC", sorted(hs & PUBLIC_HOOKS)
    if hs & ANY_LOGGED_IN_HOOKS:
        return "ANY-LOGGED-IN?", sorted(hs & ANY_LOGGED_IN_HOOKS)
    if hs:
        return "other-hook", sorted(hs)
    if depth < 2:
        best = None
        for up in sorted(callers.get(func, set())):
            v, h = classify_reach(up, hooks, callers, depth + 1)
            if v == "PUBLIC":
                return "PUBLIC(via %s)" % up, h
            if v.startswith("ANY-LOGGED-IN") and best is None:
                best = ("ANY-LOGGED-IN?(via %s)" % up, h)
        if best:
            return best
    return "unhooked/inline", []


def has_cap(func, st, depth=0, seen=None):
    """Does this handler reach a capability check - directly, or through the plugin's own guard
    wrapper?  ns-cloner-site-copier does maybe_submit_review() -> check_nonce() ->
    check_permissions() -> current_user_can(), i.e. TWO hops, and the first cut of this script only
    looked at the handler body and therefore reported every ns-cloner handler as NO-GUARD.  That is
    the protocol G-4 blind spot; guard_sweep.py already follows 3 hops for exactly this reason."""
    seen = seen or set()
    if not func or func in seen or depth > 2:
        return False
    seen.add(func)
    if func in st["caps"]:
        return True
    for _rel, _ln, line in st["bodies"].get(func, []):
        for mm in RE_CALL.finditer(line):
            callee = mm.group(1)
            if callee in st["bodies"] and has_cap(callee, st, depth + 1, seen):
                return True
    return False


def writes_of(func, st, depth=0, seen=None):
    """Write sinks in this function, following calls one hop (handlers usually delegate)."""
    seen = seen or set()
    if not func or func in seen:
        return []
    seen.add(func)
    out = []
    for rel, lineno, ln in st["bodies"].get(func, []):
        for sev, label, rx in WRITE_SINKS:
            if rx.search(ln):
                out.append((sev, label, rel, lineno, ln.strip()[:120], func))
                break
    if depth < 1:
        for rel, lineno, ln in st["bodies"].get(func, []):
            for mm in RE_CALL.finditer(ln):
                callee = mm.group(1)
                if callee in st["bodies"] and callee not in seen:
                    out.extend(writes_of(callee, st, depth + 1, seen))
    return out


def main(argv):
    for arg in argv:
        root = Path(arg)
        if not root.is_dir():
            print("=== %s MISSING ===" % arg)
            continue
        st = scan(root)
        by_action = {}
        for act, rel, lineno, func in st["mints"]:
            by_action.setdefault(act, []).append((rel, lineno, func))
        verified_funcs = {f for _, _, _, f in st["verifies"]}

        rows = []
        # (a) handlers that verify a nonce but never check a capability
        seen = set()
        for act, rel, lineno, func in st["verifies"]:
            if has_cap(func, st) or (act, func) in seen:
                continue
            seen.add((act, func))
            sites = by_action.get(act, [])
            verdicts = [classify_reach(mf, st["hooks"], st["callers"])[0] for _, _, mf in sites]
            reach = ("PUBLIC" if any(v.startswith("PUBLIC") for v in verdicts) else
                     "ANY-LOGGED-IN?" if any(v.startswith("ANY-LOGGED-IN") for v in verdicts) else
                     "no-mint-found" if not sites else "gated?")
            rows.append((reach, func, act, rel, lineno, sites, writes_of(func, st)))
        # (b) entry points with NO guard at all - worse than a leaked nonce, and the round-4
        #     version of this script could not see them because it only walked verifies.
        for func, entries in st["entries"].items():
            if has_cap(func, st) or func in verified_funcs:
                continue
            # A callback whose body is not in this plugin (a WP core function aliased under a new
            # action, e.g. lws-tools doing add_action('wp_ajax_lws_tk_downloadPlugin',
            # 'wp_ajax_install_plugin')) cannot be judged from here - core's own function runs its
            # own capability check.  Reporting it as NO-GUARD would be the HANDLER-NOT-FOUND
            # mistake protocol G-4 warns about.
            if func not in st["bodies"]:
                continue
            loc = st["bodies"][func][0]
            rows.append(("NO-GUARD", func, ",".join(sorted(entries)), loc[0], loc[1], [], writes_of(func, st)))

        def rank(r):
            reach, _, _, _, _, _, w = r
            sev = min([SEVERITY_ORDER[s] for s, *_ in w], default=9)
            return (sev, REACH_ORDER.get(reach, 9))

        rows.sort(key=rank)
        print("=== %s ===" % root.name)
        printed = 0
        for reach, func, act, rel, lineno, sites, w in rows:
            if not w and reach in ("gated?", "no-mint-found"):
                continue  # read-only AND not obviously reachable: nothing to say
            sev = min([SEVERITY_ORDER[s] for s, *_ in w], default=9)
            tag = "READ-ONLY" if not w else min(w, key=lambda x: SEVERITY_ORDER[x[0]])[0]
            star = " <<<" if (sev <= 1 and reach in ("NO-GUARD", "PUBLIC", "ANY-LOGGED-IN?")) else ""
            print("  [%s | %s] %s  (%s:%s)  guard=%s%s" % (reach, tag, func, rel, lineno, act, star))
            for mrel, mline, mfunc in sites:
                v, h = classify_reach(mfunc, st["hooks"], st["callers"])
                print("        minted %s:%s in %s [%s%s]" % (mrel, mline, mfunc or "?", v,
                                                             " " + ",".join(h) if h else ""))
            for s, label, wrel, wline, snip, infunc in sorted(w, key=lambda x: SEVERITY_ORDER[x[0]])[:6]:
                where = "" if infunc == func else " (via %s)" % infunc
                print("        WRITE %-8s %-22s %s:%s%s  %s" % (s, label, wrel, wline, where, snip))
            printed += 1
        if not printed:
            print("  (nothing with a reachable guard and a write sink)")
        print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1:])
