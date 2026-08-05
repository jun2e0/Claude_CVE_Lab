"""engine 7 — VDP-class hunting axes.

Six axes on one PHP parser.  Each exists because a previous sweep line had a *named* blind spot,
not because the class sounded interesting:

  nonce   "this handler is nonce-only - who can READ that nonce?"          (was round 4, 2026-08-01)
  write   "...and what does the handler behind it WRITE?"                  (was round 5, 2026-08-02)
  sqli    cases (2) and (4) of surviving wp_magic_quotes, plus any unquoted context
  xss     backwards: unescaped echo -> is it a front-end render -> who writes that key
  upload  denylists only, and which executable extensions the denylist forgot
  poi     the WRITER side, because get_option() maybe_unserialize()s for you
  rce     the executed value traced BACKWARDS, with allowlisted callables excluded
  authbp  is the user id attacker-chosen, and was a SECRET verified first (a nonce is not one)

The first two used to live in scripts/_nonce_provenance_20260801.py and
scripts/_nonce_write_axis_20260802.py, each with its own cruder parser.  They were never wired into
the pipeline, and that is precisely why they were forgotten between rounds - nothing asked for them.
They are folded in here, onto this module's parser, which is strictly better than either original:
it closes functions by brace depth (so file-scope template code is not smeared into the preceding
function), understands REST permission_callback, and counts role-name tests as authorization.

Reports HYPOTHESES only (protocol G-4).  Every row still has to be read and probed; several of the
patterns here are known to fire on correct code.

Rounds 1-5 of the 5k-50k band put every purpose-built tool into the *authorization* axis, which is
exactly why all six confirmed findings there were authorization-class: the other VDP types only ever
got the generic engines plus greps.

WHY EACH CLASS AXIS EXISTS, in detail
-------------------------------------
  sqli    the old sweep grepped `ORDER BY $` / `LIMIT $`, i.e. only case (3) of the four ways an
          injection survives wp_magic_quotes.  This adds case (2) values that were re-unslashed,
          and case (4) sources core never slashed at all.  Verified against this lab's own core:
          wp_magic_quotes() slashes $_GET/$_POST/$_COOKIE/$_SERVER -- so $_SERVER is NOT a case (4)
          source, contrary to what I said when proposing this axis.  The real unslashed sources are
          REST params (class-wp-rest-server.php:372-375 does set_query_params(wp_unslash($_GET)),
          so by the time a handler sees them the slashes are gone), $_FILES (set_file_params($_FILES)
          -- raw, and never touched by wp_magic_quotes), raw php://input, and getallheaders().

  xss     the old pass read whatever the engines raised, i.e. source -> sink.  The VDP bar is not
          about the source, it is about *where it renders* (site-wide) and *who could write it*
          (above Contributor).  So this one runs backwards: start at an unescaped echo, decide
          whether that echo is on a front-end path, and only then go find the writer of the exact
          option/meta key and report the writer's guard.

  upload  the old sweep grepped for the sinks.  Nearly every hit is a *whitelist*, which is why 48
          hits in round 2 produced nothing.  This one ignores whitelists and reports only blacklists
          -- then names the specific executable extensions the blacklist forgot.

  poi     the old sweep grepped `unserialize(`, which finds the *reader*.  For second-order object
          injection the reader is the boring half: WordPress calls maybe_unserialize() inside
          get_option()/get_metadata()/get_transient() for you, so a plugin can be vulnerable with
          no unserialize() call anywhere in it.  What decides the verdict is the WRITER -- whether
          an attacker-controlled *string* reaches the store.  gutena-forms closed last round on
          exactly that (its writer always stored an array).  Note sanitize_text_field() does NOT
          make a writer safe: 'O:8:"Foo":0:{}' contains no tags and survives it intact.

CLI usage (the pipeline calls scan_tree(); this is for reading one plugin by hand):
    python -m rt.axes <axis> <plugin-dir> [<plugin-dir> ...]
    axis = sqli | xss | upload | poi | rce | ssrf | authbypass | nonce | all
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from .models import Finding

SKIP_DIR = re.compile(
    r"(^|[\\/])(vendor|freemius|node_modules|jetpack_vendor|\w+_vendor|lib[\\/]tcpdf|appsero|analyst|tests?)([\\/]|$)",
    re.I,
)

# ------------------------------------------------------------------ shared PHP parsing
RE_STRIP = re.compile(r"""('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|//[^\n]*|\#[^\n]*|/\*.*?\*/)""")
RE_FUNC = re.compile(r"""^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*"""
                     r"""function\s+&?\s*([A-Za-z0-9_]+)\s*\(""")
RE_CLASS = re.compile(r"""^\s*(?:abstract\s+|final\s+)*class\s+([A-Za-z0-9_]+)""")
RE_CALL = re.compile(r"""(?:\$\w+\s*->\s*|self::|static::|parent::|[A-Za-z0-9_]+::)?\b([A-Za-z0-9_]+)\s*\(""")
# A role-name test is authorization too, even though it never calls current_user_can().
# aiko-developer-lite gates every AJAX handler on
#     in_array( 'administrator', $current_user->roles )
# and without this second alternative the poi axis reported 18 unguarded writers in a plugin that
# is in fact administrator-only.  Same G-4 blind spot as ns-cloner, different disguise.
RE_CAP = re.compile(
    r"""(current_user_can|current_user_can_for_blog|is_super_admin|user_can)\s*\(|"""
    r"""in_array\s*\(\s*['"](?:administrator|editor|author|contributor|shop_manager|"""
    r"""super_admin)['"]\s*,|"""
    r"""->\s*roles\b""", re.I)
RE_ADD_HOOK = re.compile(
    r"""add_(?:action|filter)\s*\(\s*['"]([a-z0-9_\-/.]+)['"]\s*,\s*"""
    r"""(?:(?:array\s*\(|\[)\s*[^,]+,\s*)?['"]([A-Za-z0-9_]+)['"]""", re.I)
RE_ENTRY = re.compile(
    r"""add_action\s*\(\s*['"]((?:wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)[a-z0-9_\-]+)['"]""", re.I)
RE_SHORTCODE = re.compile(
    r"""add_shortcode\s*\(\s*['"]([^'"]+)['"]\s*,\s*"""
    r"""(?:(?:array\s*\(|\[)\s*[^,]+,\s*)?['"]([A-Za-z0-9_]+)['"]""", re.I)
RE_REST_ROUTE = re.compile(r"""register_rest_route\s*\(""", re.I)
RE_VERIFY = re.compile(r"""(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(""", re.I)
RE_LIT = re.compile(r"""['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""")
RE_MINT = re.compile(
    r"""(wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(\s*['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""", re.I)
RE_REST_CB = re.compile(r"""['"]callback['"]\s*=>\s*(?:(?:array\s*\(|\[)\s*[^,]+,\s*)?['"]([A-Za-z0-9_]+)['"]""", re.I)
RE_REST_PERM = re.compile(
    r"""['"]permission_callback['"]\s*=>\s*(?:(?:array\s*\(|\[)\s*[^,]+,\s*)?['"]?([A-Za-z0-9_:$>\-]+)""", re.I)

FRONTEND_HOOKS = {"wp_head", "wp_footer", "wp_enqueue_scripts", "the_content", "the_excerpt",
                  "the_title", "template_redirect", "loop_start", "loop_end", "get_header",
                  "get_footer", "wp_print_footer_scripts", "wp_print_scripts", "comment_text",
                  "widgets_init", "wp_body_open", "init"}
ADMIN_HOOKS = {"admin_menu", "admin_init", "admin_notices", "admin_head", "admin_footer",
               "admin_enqueue_scripts", "all_admin_notices", "admin_print_scripts",
               "admin_print_footer_scripts", "network_admin_notices"}
FRONTEND_PATH = re.compile(r"(^|[\\/])(public|frontend|front-end|front|templates?|views?|widgets?)[\\/]", re.I)
ADMIN_PATH = re.compile(r"(^|[\\/])(admin|backend|back-end|dashboard)[\\/]", re.I)


def strip_lit(s):
    """Blank out string bodies and comments so brace counting is not fooled by "{$x}" or /* } */.

    Single-line only. Prefer strip_lit_stream() for whole files - see why there.
    """
    return RE_STRIP.sub(lambda m: " " * len(m.group(0)), s)


# `<<<EOT`, `<<<"EOT"`, `<<<'EOT'` (nowdoc). The label must be the last thing on the line.
RE_HEREDOC_OPEN = re.compile(r"""<<<[ \t]*(?:"(\w+)"|'(\w+)'|(\w+))[ \t]*\r?$""")


def strip_lit_stream(lines):
    """Blank strings and comments across a whole file, carrying MULTI-LINE state.

    strip_lit() is per-line and its patterns require the closing quote on the SAME line, so a
    string that spans lines leaves every continuation line looking like ordinary code. Measured
    2026-08-05 on wonderplugin-slider-lite, where

        $sql = "CREATE TABLE $table_name (
                  id ...
                )";

    made the RCE axis star `$table_name (` as a HIGH "variable function call" on a plugin that
    contains no variable function call at all. The same blindness lets a `{` or `}` inside a
    multi-line string corrupt the brace depth that decides where functions begin and end, which
    silently mis-attributes every later line in the file to the wrong function.

    Returns one blanked line per input line, same lengths, so callers can keep using it
    positionally alongside the raw text.
    """
    out, state, heredoc = [], None, None      # state: None | "'" | '"' | "/*"
    for raw in lines:
        if heredoc is not None:
            # A closing label sits alone on its line (PHP 7.3+ allows leading whitespace).
            if re.match(r"^\s*" + re.escape(heredoc) + r"\s*[;,)\]]*\s*$", raw):
                heredoc = None
            out.append(" " * len(raw))
            continue
        buf, i, n = [], 0, len(raw)
        while i < n:
            ch = raw[i]
            if state == "/*":
                if raw.startswith("*/", i):
                    buf.append("  ")
                    state, i = None, i + 2
                    continue
                buf.append(" "); i += 1; continue
            if state in ("'", '"'):
                if ch == "\\" and i + 1 < n:
                    buf.append("  "); i += 2; continue
                if ch == state:
                    state = None
                buf.append(" "); i += 1; continue
            if raw.startswith("//", i) or ch == "#":
                buf.append(" " * (n - i)); i = n; continue
            if raw.startswith("/*", i):
                state = "/*"; buf.append("  "); i += 2; continue
            mh = RE_HEREDOC_OPEN.match(raw, i)
            if mh:
                heredoc = mh.group(1) or mh.group(2) or mh.group(3)
                buf.append(" " * (n - i)); i = n; continue
            if ch in ("'", '"'):
                state = ch; buf.append(" "); i += 1; continue
            buf.append(ch); i += 1
        out.append("".join(buf))
    return out


def php_files(root, include_vendor=False):
    for p in sorted(root.rglob("*.php")):
        rel = str(p.relative_to(root))
        if include_vendor or not SKIP_DIR.search(rel):
            yield p, rel


def scan(root, include_vendor=False):
    """Parse once; every axis reads this.

    Functions are closed by brace depth (the round-5 script just ran to the next `function`, which
    smeared file-scope template code into whatever function preceded it -- fatal for the xss axis,
    where the interesting echoes usually ARE at file scope).  Code outside any function is filed
    under the pseudo-function '@file:<rel>'.
    """
    st = {"bodies": {}, "owner": {}, "hooks": {}, "entries": {}, "caps": set(),
          "callers": {}, "calls": {}, "shortcodes": {}, "rest_files": set(),
          "classes": {}, "magic": set(), "files": {}, "rest_perm": {},
          "mints": [], "verifies": []}
    for path, rel in php_files(root, include_vendor):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        st["files"][rel] = lines
        # A REST callback's guard lives in 'permission_callback', a SEPARATE function, so walking
        # the callback body finds nothing and the row would read NO-CAP.  That is the same
        # HANDLER-NOT-FOUND family as the round-5 ns-cloner bug, and gutena-forms (whose REST
        # settings writers are all permission-gated) exposed it here.  Recorded, not silently
        # treated as safe: '__return_true' and 'is_user_logged_in' still have to be read.
        text = "\n".join(lines)
        for m in RE_REST_ROUTE.finditer(text):
            win = text[m.end():m.end() + 1200]
            cbs = [x.group(1) for x in RE_REST_CB.finditer(win)]
            perms = [x.group(1) for x in RE_REST_PERM.finditer(win)]
            for i, cb in enumerate(cbs):
                st["rest_perm"].setdefault(cb, perms[i] if i < len(perms) else
                                           (perms[0] if perms else "MISSING"))
        cur, depth, pending, cls = None, 0, None, None
        filescope = "@file:" + rel
        stripped = strip_lit_stream(lines)      # multi-line aware; see strip_lit_stream()
        for i, raw in enumerate(lines):
            s = stripped[i]
            mc = RE_CLASS.match(raw)
            if mc:
                cls = mc.group(1)
            m = RE_FUNC.match(raw)
            if m and cur is None:
                pending = m.group(1)
            key = cur or pending or filescope
            st["bodies"].setdefault(key, []).append((rel, i + 1, raw, s))
            st["owner"].setdefault(key, (rel, i + 1, cls))
            if pending is not None:
                if "{" in s:
                    cur, depth, pending = pending, s.count("{") - s.count("}"), None
                    st["classes"][cur] = cls
                    if depth <= 0:
                        cur, depth = None, 0
            elif cur is not None:
                depth += s.count("{") - s.count("}")
                if depth <= 0:
                    cur, depth = None, 0
            for mm in RE_ADD_HOOK.finditer(raw):
                st["hooks"].setdefault(mm.group(2), set()).add(mm.group(1).lower())
            for mm in RE_ENTRY.finditer(raw):
                ids = re.findall(r"""['"]([A-Za-z0-9_]+)['"]""", raw[mm.end():])
                if ids:
                    st["entries"].setdefault(ids[-1], set()).add(mm.group(1))
            for mm in RE_SHORTCODE.finditer(raw):
                st["shortcodes"].setdefault(mm.group(2), set()).add(mm.group(1))
            if RE_REST_ROUTE.search(raw):
                st["rest_files"].add(rel)
            for mm in RE_MINT.finditer(raw):
                st["mints"].append((mm.group(2), rel, i + 1, key))
            mv = RE_VERIFY.search(raw)
            if mv:
                # The action sits in a different argument position per function:
                # check_ajax_referer('action', 'field') puts it FIRST, but
                # wp_verify_nonce($_POST['field'], 'action') puts it LAST.  Taking the first
                # literal for both made wp_verify_nonce($x, 'webdev') resolve to the field name,
                # so every mint lookup missed.
                lits = RE_LIT.findall(raw[mv.start():])
                if lits:
                    st["verifies"].append(
                        (lits[-1] if mv.group(1).lower() == "wp_verify_nonce" else lits[0],
                         rel, i + 1, key))
            if RE_CAP.search(raw) and key:
                st["caps"].add(key)
            if re.match(r"""^\s*(?:public\s+)?function\s+__(destruct|wakeup|toString|call|invoke)\b""", raw):
                st["magic"].add("%s::%s" % (cls or rel, m.group(1) if m else "?"))
            for mm in RE_CALL.finditer(s):
                callee = mm.group(1)
                if callee != key:
                    st["calls"].setdefault(key, set()).add(callee)
                    st["callers"].setdefault(callee, set()).add(key)
    return st


def _walk(start, st, edges, max_depth):
    """Breadth-first walk of the call graph, yielding (func, path) nearest-first.

    BFS, not DFS, and expansion sorted - and BOTH matter, because the DFS version of these walkers
    was silently WRONG and silently NONDETERMINISTIC at the same time.  It shared one `seen` set
    across the whole recursion, so a function first reached down a deep branch was marked seen and
    the depth cutoff then discarded it, even when a SHORTER path to it existed inside the budget.
    Which happened depended on set iteration order, i.e. on PYTHONHASHSEED, so the same plugin
    scanned twice could give different answers.  Measured 2026-08-05 on wp-staging: has_cap()
    returned True under one hash seed and False under four others, and the False runs turned ten
    capability-checked AJAX handlers into NO-GUARD rows.  A guard detector that changes its mind
    between runs is worse than one that is merely conservative.
    """
    if not start:
        return
    seen = {start}
    frontier = [(start, (start,))]
    for _ in range(max_depth + 1):
        yield from frontier
        nxt = []
        for f, path in frontier:
            for nb in sorted(edges(f)):
                if nb in st["bodies"] and nb not in seen:
                    seen.add(nb)
                    nxt.append((nb, path + (nb,)))
        if not nxt:
            return
        frontier = nxt


def has_cap(func, st, max_depth=3):
    """Capability check reachable from here, following the plugin's own guard wrappers (G-4).

    Kept transitive because ns-cloner-site-copier routes every handler through
    check_nonce() -> check_permissions() -> current_user_can(), two hops, and the first cut of the
    round-5 script reported all six of its handlers as unguarded without this.
    """
    return any(f in st["caps"]
               for f, _p in _walk(func, st, lambda x: st["calls"].get(x, ()), max_depth))


# A REST permission_callback of __return_true is no guard; is_user_logged_in() is Subscriber-level,
# which for most of the accepted VDP types is still "unauthenticated enough" to matter.  Neither is
# treated as a guard, but both are printed so the row gets read rather than silently dropped.
WEAK_PERMS = {"__return_true", "__return_false", "is_user_logged_in", "MISSING", "0", "1"}


def guard_label(func, st):
    if has_cap(func, st):
        return "CAP"
    p = st["rest_perm"].get(func)
    if p:
        return ("REST:" + p)[:26]
    # File-scope code in an admin/ directory that mints or checks a nonce is almost always the body
    # of an admin page, whose real guard is the capability argument of add_menu_page() -- which is
    # in a different file and invisible from here.  facebook-auto-publish produced 19 rows labelled
    # NO-CAP that are all manage_options.  Say "unknown", not "unguarded": the difference is whether
    # the label is a fact or a claim.
    if func.startswith("@file:"):
        rel = func[len("@file:"):]
        if ADMIN_PATH.search(rel) or "admin" in rel.lower():
            for _r, _l, raw, _s in body(func, st):
                if re.search(r"""wp_nonce_field|wp_verify_nonce|check_admin_referer|wp_nonce_ays""", raw):
                    return "ADMIN-PAGE? cap-in-menu"
    return "NO-CAP"


def guarded(func, st):
    """Guarded enough that a row should NOT become a gate-blocking candidate.

    Deliberately weaker than "proven safe".  File-scope code on an admin page counts here even
    though its capability lives in another file, because the measured false-positive rate for that
    shape is total: facebook-auto-publish produced 19 such rows and all 19 were manage_options.
    Starring them would put 19 candidates per plugin in front of the gate for no signal.  They are
    still PRINTED with the honest 'ADMIN-PAGE? cap-in-menu' label - the choice is between
    gate-blocking and visible, not between visible and hidden.
    """
    if has_cap(func, st):
        return True
    if guard_label(func, st).startswith("ADMIN-PAGE?"):
        return True
    p = st["rest_perm"].get(func)
    return bool(p) and p not in WEAK_PERMS


def reach_of(func, st, max_depth=2):
    """Coarse reachability label for a function: how does a request get here?"""
    tags = set()
    for f, _p in _walk(func, st, lambda x: st["callers"].get(x, ()), max_depth):
        if f in st["entries"]:
            acts = st["entries"][f]
            tags.add("AJAX-NOPRIV" if any(a.startswith(("wp_ajax_nopriv_", "admin_post_nopriv_"))
                                          for a in acts) else "AJAX-AUTH")
        if f in st["shortcodes"]:
            tags.add("SHORTCODE")
        hs = st["hooks"].get(f, set())
        if hs & FRONTEND_HOOKS:
            tags.add("FRONTEND")
        if hs & ADMIN_HOOKS:
            tags.add("ADMIN")
    return tags


def body(func, st):
    return st["bodies"].get(func, [])


def find_key_literal(line):
    """First string literal on the line -- used as the option/meta key."""
    m = re.search(r"""['"]([A-Za-z0-9_\-.:/ ]{2,80})['"]""", line)
    return m.group(1) if m else None


def store_key(line, rx):
    """The option/meta key of the store call on this line.

    Not "the first literal on the line": for
        echo '<div class="banner">' . get_option('xx_banner_html');
    the first literal is the markup, and the validation fixture caught this returning "banner".
    Taking the first literal AFTER the store call works for get_option('k') and for the
    get_post_meta($id, 'k', true) / get_user_meta($uid, 'k', true) shapes alike, because their
    first argument is never a quoted string.
    """
    m = rx.search(line)
    if not m:
        return None
    lit = re.search(r"""['"]([A-Za-z0-9_\-.:/]{2,80})['"]""", line[m.end():])
    return lit.group(1) if lit else None


# Rank tables shared by the printers and by scan_tree(), so the CLI's "<<<" and the rows that
# become KB candidates can never drift apart.
_SQLI_ORDER = {"REST-PARAM": 0, "FILES": 0, "RAW-BODY": 0, "HEADERS": 0,
               "UNSLASHED-REQUEST": 1, "SLASHED-REQUEST": 2, "STORED(2nd-order)": 3}
_UPLOAD_ORDER = {"BLACKLIST-UPLOAD": 0, "TEST_TYPE=false": 1, "NO-EXT-CHECK": 2,
                 "DELETE-NO-PATH-GUARD": 3, "READ/INCLUDE-NO-PATH-GUARD": 4}
_POI_ORDER = {"READ-REQUEST": 0, "WRITER": 1, "READ-STORED": 2}


# =================================================================== axis 1: SQLi (2) and (4)
RE_WPDB = re.compile(r"""\$\w+\s*->\s*(query|get_var|get_row|get_col|get_results)\s*\(""", re.I)
RE_PREPARE = re.compile(r"""->\s*prepare\s*\(""", re.I)
RE_SQL_TEXT = re.compile(r"""\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|REPLACE\s+INTO)\b""", re.I)

UNSLASHED_SOURCES = [
    ("REST-PARAM", re.compile(
        r"""\$\w*(?:request|req)\w*\s*->\s*(?:get_param|get_json_params|get_body_params|"""
        r"""get_query_params|get_file_params)\s*\(|\$\w*request\w*\s*\[""", re.I)),
    ("FILES", re.compile(r"""\$_FILES\s*\[""")),
    ("RAW-BODY", re.compile(r"""php://input|json_decode\s*\(\s*\$?\w*(?:raw|body|input|payload)""", re.I)),
    ("HEADERS", re.compile(r"""(getallheaders|apache_request_headers)\s*\(""", re.I)),
]
RE_UNSLASH = re.compile(r"""(wp_unslash|stripslashes|stripslashes_deep|urldecode|rawurldecode)\s*\(""", re.I)
RE_SLASHED_SRC = re.compile(r"""\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[""")
RE_STORE_READ = re.compile(
    r"""(get_option|get_post_meta|get_user_meta|get_term_meta|get_transient|get_site_option)\s*\(""", re.I)
RE_CAST_SAFE = re.compile(
    r"""(intval|absint|floatval|\(\s*int\s*\)|\(\s*float\s*\)|\(\s*bool\s*\)|"""
    r"""esc_sql|prepare|sanitize_key|array_map\s*\(\s*['"]intval|in_array)\s*\(?""", re.I)


def classify_sql_var(var, func, st, depth=0, casts_sanitize=True):
    """Where did $var come from?  Worst wins.  Follows one call hop for parameters.

    `casts_sanitize` is per-axis, not a universal truth.  For sqli, intval()/absint() end the
    story - there is no injection left.  For authbypass they end nothing: `wp_set_auth_cookie(
    intval($_GET['user_id']))` is a total bypass and the cast is what makes the id *valid*.  The
    payload there is the identity, not the syntax.  The authbypass axis missed its own positive
    control until this became a parameter.
    """
    best = None
    rank = {"REST-PARAM": 0, "FILES": 0, "RAW-BODY": 0, "HEADERS": 0,
            "UNSLASHED-REQUEST": 1, "STORED(2nd-order)": 2, "SLASHED-REQUEST": 3}
    asn = re.compile(r"""\$%s\s*(?:\[[^\]]*\])?\s*(?:=|\.=)[^=]""" % re.escape(var))
    fe = re.compile(r"""foreach\s*\([^)]*as\s*(?:\$\w+\s*=>\s*)?\$%s\b""" % re.escape(var))
    for rel, lineno, raw, _s in body(func, st):
        if not (asn.search(raw) or fe.search(raw)):
            continue
        rhs = raw.split("=", 1)[1] if "=" in raw else raw
        if casts_sanitize and RE_CAST_SAFE.search(rhs):
            continue
        for label, rx in UNSLASHED_SOURCES:
            if rx.search(rhs):
                cand = label
                break
        else:
            if RE_UNSLASH.search(rhs) and RE_SLASHED_SRC.search(rhs):
                cand = "UNSLASHED-REQUEST"
            elif RE_UNSLASH.search(rhs):
                cand = "UNSLASHED-REQUEST"
            elif RE_SLASHED_SRC.search(rhs):
                cand = "SLASHED-REQUEST"
            elif RE_STORE_READ.search(rhs):
                cand = "STORED(2nd-order)"
            else:
                m2 = re.findall(r"""\$([A-Za-z_]\w*)""", rhs)
                cand = None
                if depth < 2:
                    for v2 in m2[:3]:
                        if v2 != var:
                            sub = classify_sql_var(v2, func, st, depth + 1, casts_sanitize)
                            if sub and (cand is None or rank[sub] < rank[cand]):
                                cand = sub
        if cand and (best is None or rank[cand] < rank[best]):
            best = cand
    if best is None and depth < 2:
        # a parameter: look at what the callers pass
        # sorted, not list(): st["callers"] is a SET, so an unsorted [:6] slice picks a different
        # six callers on every run - the same PYTHONHASHSEED nondeterminism _walk() documents.
        for up in sorted(st["callers"].get(func, ()))[:6]:
            if up in st["bodies"]:
                for _rel, _ln, raw, _s in body(up, st):
                    if func + "(" in raw:
                        for label, rx in UNSLASHED_SOURCES:
                            if rx.search(raw):
                                return label
                        if RE_UNSLASH.search(raw):
                            return "UNSLASHED-REQUEST"
                        if RE_SLASHED_SRC.search(raw) and not (casts_sanitize and RE_CAST_SAFE.search(raw)):
                            return "SLASHED-REQUEST"
    return best


def axis_sqli(root, st):
    rows = []
    for func, lines in st["bodies"].items():
        for rel, lineno, raw, s in lines:
            if not RE_WPDB.search(raw) or RE_PREPARE.search(raw):
                continue
            # gather the query text: this line, plus assignments to a variable passed in
            text = raw
            m = re.search(r"""->\s*(?:query|get_var|get_row|get_col|get_results)\s*\(\s*\$(\w+)""", raw)
            if m:
                qv = m.group(1)
                for _r, _l, r2, _s2 in lines:
                    if re.search(r"""\$%s\s*(?:\.)?=""" % re.escape(qv), r2) and RE_SQL_TEXT.search(r2):
                        text += "\n" + r2
                if RE_PREPARE.search(text):
                    continue
            if not RE_SQL_TEXT.search(text):
                continue
            for mv in re.finditer(r"""(['"]?)\{?\$([A-Za-z_]\w*)""", text):
                var = mv.group(2)
                if var in ("wpdb", "this", "table_name", "prefix"):
                    continue
                pre = text[max(0, mv.start() - 1):mv.start() + 1]
                quoted = "'" in pre or '"' in pre
                src = classify_sql_var(var, func, st)
                if not src:
                    continue
                if src == "SLASHED-REQUEST" and quoted:
                    continue  # case (1): wp_magic_quotes handles it -- this is the 265-FP class
                if src == "STORED(2nd-order)" and quoted:
                    continue
                rows.append((src, quoted, func, rel, lineno, var, raw.strip()[:130]))
    rows.sort(key=lambda r: (_SQLI_ORDER.get(r[0], 9), r[3], r[4]))
    seen, out = set(), []
    for r in rows:
        k = (r[3], r[4], r[5])
        if k not in seen:
            seen.add(k)
            out.append(r)
    print("--- sqli (cases 2 and 4: re-unslashed, or never slashed) ---")
    if not out:
        print("    (none)")
    for src, quoted, func, rel, lineno, var, snip in out[:25]:
        tags = sorted(reach_of(func, st)) or ["?"]
        guard = guard_label(func, st)
        # BARE context is starred no matter where the value came from.  The star rule originally
        # only lit up cases (2) and (4) -- "the new ground" -- and as a result the round's one
        # CONFIRMED finding (reorder-post-within-categories, a plain slashed $_POST interpolated
        # with no quotes around it) was printed unstarred, below rows that all closed as noise.
        # Unquoted context is precisely where the slashing cannot help, so it ranks with them.
        star = " <<<" if (_SQLI_ORDER.get(src, 9) <= 1 or not quoted) else ""
        print("    [%-17s %-9s] $%s in %s (%s:%s) reach=%s %s%s" % (
            src, "quoted" if quoted else "BARE", var, func, rel, lineno,
            ",".join(tags), guard, star))
        print("        %s" % snip)
    return out


# =================================================================== axis 2: XSS, sink -> source
RE_ECHO = re.compile(r"""(?:^|[;{}\s])(echo|print)\s|<\?=|\bprintf\s*\(|\bvprintf\s*\(""")
RE_ESCAPED = re.compile(
    r"""(esc_html|esc_attr|esc_url|esc_url_raw|esc_js|esc_textarea|esc_html_e|esc_attr_e|"""
    r"""esc_html__|esc_attr__|wp_kses|wp_kses_post|wp_kses_data|sanitize_text_field|sanitize_key|"""
    r"""intval|absint|floatval|\(\s*int\s*\)|number_format|json_encode|wp_json_encode|"""
    r"""antispambot|htmlspecialchars|htmlentities|urlencode|rawurlencode|esc_like|"""
    # Date/number formatters: the value that reaches the page is a formatted date or number, not the
    # stored string.  structured-content produced 7 SITE-WIDE rows of
    #     echo date_i18n( get_option('date_format'), strtotime($atts['birthdate']) );
    # where the only "stored" input is the site's own admin-owned format option.
    r"""date_i18n|wp_date|mysql2date|get_the_date|get_the_time|human_time_diff|"""
    r"""number_format_i18n|size_format|checked|selected|disabled)\s*\(""", re.I)
STORE_READ_KEYED = re.compile(
    r"""(get_option|get_site_option|get_post_meta|get_user_meta|get_term_meta|get_transient)\s*\(""", re.I)
RE_REFLECT = re.compile(r"""\$_(GET|POST|REQUEST|COOKIE)\s*\[|\$_SERVER\s*\[\s*['"](QUERY_STRING|REQUEST_URI|HTTP_REFERER|PHP_SELF)""")
WRITE_KEYED = re.compile(
    r"""(update_option|add_option|update_site_option|update_post_meta|add_post_meta|"""
    r"""update_user_meta|add_user_meta|update_term_meta|set_transient)\s*\(""", re.I)


def writers_of_key(key, st):
    """Reverse half of the trace: who can write the exact store key this echo reads?"""
    out = []
    if not key:
        return out
    for func, lines in st["bodies"].items():
        for rel, lineno, raw, _s in lines:
            if WRITE_KEYED.search(raw) and key in raw:
                out.append((func, rel, lineno, guard_label(func, st),
                            sorted(reach_of(func, st)) or ["?"], raw.strip()[:110]))
    return out


def axis_xss(root, st):
    print("--- xss (reverse: unescaped output -> render surface -> writer) ---")
    rows = []
    for func, lines in st["bodies"].items():
        for rel, lineno, raw, _s in lines:
            if not RE_ECHO.search(raw):
                continue
            # NOT `"$" in raw`: the commonest stored-XSS shape has no variable at all --
            #     echo '<div>' . get_option('xx_banner_html') . '</div>';
            # the validation fixture caught this axis returning nothing because of that guard.
            if "$" not in raw and not STORE_READ_KEYED.search(raw):
                continue
            if RE_ESCAPED.search(raw):
                continue
            src, key = None, None
            if STORE_READ_KEYED.search(raw):
                src, key = "STORED", store_key(raw, STORE_READ_KEYED)
            elif RE_REFLECT.search(raw):
                src = "REFLECTED"
            else:
                for v in re.findall(r"""\$([A-Za-z_]\w*)""", raw)[:4]:
                    asn = re.compile(r"""\$%s\s*(?:\[[^\]]*\])?\s*(?:=|\.=)[^=]""" % re.escape(v))
                    for _r, _l, r2, _s2 in lines:
                        if asn.search(r2) and not RE_ESCAPED.search(r2):
                            if STORE_READ_KEYED.search(r2):
                                src, key = "STORED", store_key(r2, STORE_READ_KEYED)
                            elif RE_REFLECT.search(r2):
                                src = "REFLECTED"
                    if src:
                        break
            if not src:
                continue
            tags = reach_of(func, st)
            if FRONTEND_PATH.search(rel):
                tags.add("FRONTEND")
            if ADMIN_PATH.search(rel):
                tags.add("ADMIN")
            sitewide = bool(tags & {"FRONTEND", "SHORTCODE", "AJAX-NOPRIV"})
            rows.append((src, sitewide, func, rel, lineno, key, sorted(tags) or ["?"],
                         raw.strip()[:120]))
    rows.sort(key=lambda r: (0 if r[1] else 1, 0 if r[0] == "STORED" else 1, r[3], r[4]))
    if not rows:
        print("    (none)")
    shown = 0
    for src, sitewide, func, rel, lineno, key, tags, snip in rows:
        if shown >= 20:
            break
        shown += 1
        scope = "SITE-WIDE" if sitewide else "admin-only"
        star = " <<<" if sitewide else ""
        print("    [%-9s %-10s] %s (%s:%s) reach=%s key=%s%s" % (
            src, scope, func, rel, lineno, ",".join(tags), key, star))
        print("        %s" % snip)
        if src == "STORED" and sitewide:
            ws = writers_of_key(key, st)
            if not ws:
                print("        writer: (none found for key %r -- read by hand)" % key)
            for wfunc, wrel, wline, wcap, wtags, wsnip in ws[:4]:
                print("        writer %s (%s:%s) %s reach=%s | %s" % (
                    wfunc, wrel, wline, wcap, ",".join(wtags), wsnip))
    return rows


# =================================================================== axis 3: upload / file ops
UPLOAD_SINK = re.compile(
    r"""(move_uploaded_file|wp_handle_upload|wp_handle_sideload|wp_upload_bits|media_handle_upload|"""
    r"""media_handle_sideload|media_sideload_image|file_put_contents|fwrite|copy|rename)\s*\(""", re.I)
DELETE_SINK = re.compile(r"""(unlink|wp_delete_file|rmdir|wp_delete_attachment)\s*\(\s*\$""", re.I)
READ_SINK = re.compile(r"""(readfile|file_get_contents|fpassthru|include|include_once|require|require_once)\s*[\s(]\s*\$""", re.I)

# Whether a list of extensions is an ALLOW list or a DENY list is decided by what is IN it, not by
# whether the call is negated.  The validation fixture caught the first cut of this: real denylists
# are usually written positively --  if (in_array($ext, array('php','exe'))) wp_die();  -- and a
# `!\s*in_array` pattern misses every one of them, which would have made this whole axis vacuous.
SAFE_EXTS = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "tif", "tiff", "svg", "pdf", "csv",
             "zip", "rar", "7z", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "rtf",
             "mp3", "mp4", "m4a", "mov", "avi", "wmv", "wav", "ogg", "webm", "json", "xml", "vtt",
             "srt", "eot", "ttf", "woff", "woff2", "otf"}
EXEC_EXTS = {"php", "php2", "php3", "php4", "php5", "php6", "php7", "php8", "phps", "pht", "phtm",
             "phtml", "phar", "inc", "hphp", "ctp", "module", "htaccess", "htpasswd", "shtml",
             "asp", "aspx", "jsp", "jspx", "cgi", "pl", "py", "rb", "sh", "bash", "exe", "dll",
             "so", "cfm", "user.ini", "ini"}
RE_ARRAY_LIT = re.compile(r"""(?:array\s*\(|\[)([^()\[\]]{0,400})[)\]]""")
RE_LIT_IN_LIST = re.compile(r"""['"]\.?([A-Za-z0-9_.]{1,12})['"]""")
FUNC_WHITELIST_SIG = re.compile(
    r"""(wp_check_filetype_and_ext|wp_check_filetype|getimagesize|exif_imagetype|finfo_file|"""
    r"""finfo_open|wp_get_mime_types|get_allowed_mime_types|image_type_to_extension)\s*\(""", re.I)
RE_EXT_DENY_STR = re.compile(
    r"""(?:preg_match|preg_replace|str_replace|stripos|strpos|str_ends_with|substr_count)"""
    r"""[^\n]{0,90}['"][^'"]{0,40}\b(?:php|phtml|phar|phtm)\b""", re.I)
# Ordered by exploit value, NOT alphabetically: the report truncates this list, and the validation
# fixture caught the first cut pushing `phar` off the end behind php3/php4/php7/php8 -- i.e. hiding
# the single most useful miss behind four variants that are rarely mapped to the PHP handler.
DANGEROUS_EXT = ["phar", "phtml", "pht", "phtm", "htaccess", "user.ini", "shtml", "inc",
                 "php", "php5", "php7", "php8", "php3", "php4", "phps"]


def ext_lists(blob):
    """Split every array literal in the function into (allow-ish, deny-ish) by its contents."""
    allow, deny = [], []
    for m in RE_ARRAY_LIT.finditer(blob):
        lits = {x.lower() for x in RE_LIT_IN_LIST.findall(m.group(1))}
        if not lits:
            continue
        if lits & EXEC_EXTS:
            deny.append(lits)
        elif len(lits & SAFE_EXTS) >= 2:
            allow.append(lits)
    return allow, deny
TEST_TYPE_OFF = re.compile(r"""['"]test_type['"]\s*=>\s*(?:false|0)""", re.I)
RE_PATH_SAFE = re.compile(r"""(basename|realpath|wp_normalize_path|sanitize_file_name|"""
                          r"""validate_file|wp_upload_dir|str_starts_with|strpos\s*\()""", re.I)


def axis_upload(root, st):
    print("--- upload (blacklists only; whitelists are the 48-hit noise class) ---")
    rows = []
    for func, lines in st["bodies"].items():
        blob = "\n".join(r for _rel, _l, r, _s in lines)
        has_up = UPLOAD_SINK.search(blob)
        has_del = DELETE_SINK.search(blob)
        has_read = READ_SINK.search(blob)
        if not (has_up or has_del or has_read):
            continue
        allow, deny = ext_lists(blob)
        whitelist = bool(allow) or bool(FUNC_WHITELIST_SIG.search(blob))
        blacklist = bool(deny) or bool(RE_EXT_DENY_STR.search(blob))
        test_off = bool(TEST_TYPE_OFF.search(blob))
        req = bool(RE_SLASHED_SRC.search(blob) or any(rx.search(blob) for _l, rx in UNSLASHED_SOURCES))
        if not req:
            continue
        cap = guarded(func, st)
        label = guard_label(func, st)
        tags = sorted(reach_of(func, st)) or ["?"]
        verdicts = []
        if has_up and blacklist and not whitelist:
            covered = set().union(*deny) if deny else set()
            missing = [e for e in DANGEROUS_EXT if e not in covered]
            verdicts.append(("BLACKLIST-UPLOAD",
                             "denies %s | misses: %s" % (sorted(covered & EXEC_EXTS)[:6] or "?",
                                                         ",".join(missing[:10]))))
        if has_up and test_off:
            verdicts.append(("TEST_TYPE=false", "core mime check disabled"))
        if has_up and not whitelist and not blacklist:
            verdicts.append(("NO-EXT-CHECK", "no whitelist and no blacklist in this function"))
        if has_del and not RE_PATH_SAFE.search(blob):
            verdicts.append(("DELETE-NO-PATH-GUARD", "unlink/wp_delete_file on $var, no basename/realpath"))
        if has_read and not RE_PATH_SAFE.search(blob):
            verdicts.append(("READ/INCLUDE-NO-PATH-GUARD", "variable path, no basename/realpath"))
        for kind, note in verdicts:
            rows.append((kind, cap, label, tags, func, note))
    rows.sort(key=lambda r: (0 if not r[1] else 1, _UPLOAD_ORDER.get(r[0], 9)))
    if not rows:
        print("    (none)")
    for kind, cap, label, tags, func, note in rows[:20]:
        loc = st["owner"].get(func, ("?", 0, None))
        star = " <<<" if (not cap and _UPLOAD_ORDER.get(kind, 9) <= 2) else ""
        print("    [%-26s %-26s] %s (%s:%s) reach=%s%s" % (
            kind, label, func, loc[0], loc[1], ",".join(tags), star))
        print("        %s" % note)
    return rows


# =================================================================== axis 4: POI, writer side
POI_READ = re.compile(r"""\bunserialize\s*\(""", re.I)
MAYBE_UNSER_STORE = re.compile(
    r"""(update_option|add_option|update_site_option|add_site_option|update_post_meta|add_post_meta|"""
    r"""update_user_meta|add_user_meta|update_term_meta|set_transient|set_site_transient)\s*\(""", re.I)
POI_VALUE_SAFE = re.compile(
    r"""(intval|absint|floatval|\(\s*int\s*\)|\(\s*float\s*\)|\(\s*bool\s*\)|boolval|"""
    r"""wp_json_encode|json_encode|serialize\s*\(|array\s*\(|\[\s*\]|maybe_serialize|"""
    r"""sanitize_key|in_array|wp_parse_args|array_map|count\s*\()""", re.I)
RE_ARRAYISH_ASSIGN = re.compile(
    r"""=\s*(?:array\s*\(|\[|wp_parse_args|array_map|array_merge|array_filter|shortcode_atts|"""
    r"""json_decode\s*\([^;]*,\s*true|->\s*get_json_params|->\s*get_params)""", re.I)


def is_arrayish(var, func, st):
    """Is $var an array by the time it is stored?

    get_option() runs maybe_unserialize() on read, so a stored STRING is the object-injection
    primitive -- but a stored ARRAY is serialized by WordPress itself and comes back as an array,
    which is why gutena-forms closed last round.  Its REST settings writers are `$settings`, used
    throughout as `$settings['x']`, and the first cut of this axis reported all six of them.
    """
    v = re.escape(var)
    pats = [re.compile(r"""\$%s\s*\[""" % v),
            re.compile(r"""foreach\s*\(\s*\$%s\b""" % v),
            re.compile(r"""(?:is_array|count|array_keys|array_values|array_merge|wp_parse_args|"""
                       r"""array_map|array_filter|implode|in_array)\s*\([^)]*\$%s\b""" % v, re.I)]
    for _rel, _l, raw, _s in body(func, st):
        if any(p.search(raw) for p in pats):
            return True
        if re.search(r"""\$%s\s*=[^=]""" % v, raw) and RE_ARRAYISH_ASSIGN.search(raw):
            return True
    return False


def gadget_surface(root, st):
    """Is there anything in THIS plugin that a smuggled object could actually trigger?

    Second-order object injection needs a gadget - a __destruct/__wakeup/__toString, or a vendored
    library full of them.  With neither, a stored object has nothing to fire and there is no PoC to
    write.  Measured 2026-08-04: cozy-essential-addons, aiko-developer-lite and
    forget-about-shortcode-buttons had none, and between them accounted for 18 of the 25 poi rows
    in a 20-plugin round.

    ⚠ This is a RANKING signal, not a safety proof.  A gadget living in another plugin, a theme, or
    core can trigger an object stored here, so rows without a local gadget are still printed - they
    just do not become gate-blocking candidates.
    """
    if st["magic"]:
        return True, "magic methods: " + ", ".join(sorted(st["magic"])[:3])
    try:
        for p in root.rglob("composer.json"):
            return True, "composer/vendor tree at %s" % p.parent.name
    except OSError:
        pass
    return False, "no magic methods and no vendor tree in this plugin"


GADGET_LIBS = re.compile(
    r"(monolog|guzzle|phpseclib|doctrine|symfony|swiftmailer|phpmailer|faker|"
    r"laravel|thephpleague|twig|smarty|mustache|zendframework|laminas)", re.I)


def axis_poi(root, st):
    print("--- poi (writer side: an attacker-controlled STRING reaching a maybe_unserialize store) ---")
    rows = []
    for func, lines in st["bodies"].items():
        for rel, lineno, raw, _s in lines:
            m = MAYBE_UNSER_STORE.search(raw)
            if not m:
                continue
            args = raw[m.end():]
            # value = the argument after the key; crude but the rows get read anyway
            parts = args.split(",")
            val = ",".join(parts[1:]) if len(parts) > 1 else ""
            if not val.strip():
                continue
            src = None
            for label, rx in UNSLASHED_SOURCES:
                if rx.search(val):
                    src = label
                    break
            if src is None:
                if RE_SLASHED_SRC.search(val):
                    src = "REQUEST"
                elif RE_UNSLASH.search(val):
                    src = "UNSLASHED-REQUEST"
            if src is None:
                for v in re.findall(r"""\$([A-Za-z_]\w*)""", val)[:3]:
                    got = classify_sql_var(v, func, st)
                    if got:
                        src = got
                        break
            if src is None:
                continue
            if POI_VALUE_SAFE.search(val):
                continue  # cast, array or json: get_option() gives back a non-string
            # Only a BARE $var can be the array WordPress serializes for us.  `$_POST['pref']` is an
            # element access, i.e. a string -- and the first cut of this check read the `$_POST[`
            # and concluded "array", which silently deleted the axis's own positive control.
            vs = []
            for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", val):
                if not val[mv.end():].lstrip().startswith("["):
                    vs.append(mv.group(1))
            if vs and all(is_arrayish(v, func, st) for v in vs[:2]):
                continue  # WordPress serializes the array itself; nothing attacker-shaped survives
            rows.append(("WRITER", src, guard_label(func, st), guarded(func, st), func, rel,
                         lineno, store_key(raw, MAYBE_UNSER_STORE), raw.strip()[:120]))
        for rel, lineno, raw, _s in lines:
            if POI_READ.search(raw):
                arg = raw[POI_READ.search(raw).end():]
                kind = ("READ-REQUEST" if (RE_SLASHED_SRC.search(arg) or RE_UNSLASH.search(arg)
                                           or any(rx.search(arg) for _l, rx in UNSLASHED_SOURCES))
                        else "READ-STORED" if RE_STORE_READ.search(arg) else None)
                if kind:
                    rows.append((kind, "-", guard_label(func, st), guarded(func, st), func, rel,
                                 lineno, find_key_literal(raw), raw.strip()[:120]))
    rows.sort(key=lambda r: (_POI_ORDER.get(r[0], 9), 0 if not r[3] else 1))
    gadgets = sorted(st["magic"])[:6]
    vend = [str(p.relative_to(root)) for p in root.rglob("composer.json")][:3]
    libs = sorted(set(GADGET_LIBS.findall(" ".join(str(p) for p in root.rglob("*")))))[:8]
    if not rows:
        print("    (none)")
    has_gadget, gadget_why = gadget_surface(root, st)
    for kind, src, label, is_g, func, rel, lineno, key, snip in rows[:20]:
        # A WRITER with no local gadget cannot be turned into a PoC from this plugin alone.
        nogadget = (kind == "WRITER" and not has_gadget)
        star = " <<<" if (kind in ("READ-REQUEST", "WRITER") and not is_g and not nogadget) else ""
        if nogadget:
            star = "  NO-GADGET-IN-PLUGIN"
        print("    [%-13s %-17s %-26s] %s (%s:%s) key=%s%s" % (
            kind, src, label, func, rel, lineno, key, star))
        print("        %s" % snip)
    print("    gadget surface: magic methods in plugin=%s | vendor libs=%s | composer=%s" % (
        gadgets or "none", libs or "none", vend or "none"))
    return rows


# =================================================================== axis 5: RCE / code execution
# The old coverage was rules.py matching `eval` / `call_user_func` / `extract` on a single line.
# That cannot work for this class: call_user_func with a LITERAL callable is everywhere in normal
# plugin code, and with a request-derived one it is the bug - the difference is never on the line.
# So this axis does what the sqli axis does: find the sink, then trace the executed value BACKWARDS
# to see whether a request reaches it, and check whether an allowlist stands in the way.
#
# Slashing is irrelevant here (unlike sqli), so any request source counts, including plain $_GET.
# The callable sits at a FIXED argument position per function, and the other arguments are data.
# Tracing every $var in the call conflates "the data is attacker-controlled" (normal, e.g.
# array_map('absint', $ids)) with "the callable is attacker-controlled" (the bug). gutena-forms'
# `array_map('absint', array_filter($entry_ids, 'is_numeric'))` got starred by the first cut of this
# axis for exactly that reason - the axis committing the line-level mistake it exists to avoid.
# None = every argument is the payload (eval, shell), so trace all of them.
RCE_SINKS = [
    ("CRITICAL", "eval / dynamic code", None, re.compile(
        r"""(?<![>\w$])\b(eval|assert|create_function)\s*\(""")),
    ("CRITICAL", "shell command", None, re.compile(
        r"""(?<![>\w$])\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(""")),
    ("HIGH", "callable injection", 0, re.compile(
        r"""(?<![>\w$])\b(call_user_func|call_user_func_array|array_map|"""
        r"""register_shutdown_function|forward_static_call|forward_static_call_array)\s*\(""")),
    ("HIGH", "callable injection", 1, re.compile(
        r"""(?<![>\w$])\b(array_filter|array_walk|array_reduce|usort|uasort|uksort|"""
        r"""iterator_apply|preg_replace_callback)\s*\(""")),
    ("HIGH", "variable function call", "self", re.compile(r"""(?<![>\w])(?<!new\s)\$(\w+)\s*\(""")),
    ("MED", "dynamic class instantiation", "self", re.compile(r"""\bnew\s+\$(\w+)\s*\(""")),
    ("MED", "legacy preg_replace /e", None, re.compile(
        r"""preg_replace\s*\(\s*['"][^'"]*['"]\s*[eimsuxADSUXJ]*e""")),
    ("MED", "extract() over request data", None, re.compile(
        r"""\bextract\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|wp_unslash\s*\(\s*\$_)""")),
]


def split_args(text: str) -> list[str]:
    """Top-level arguments of a call, given the text starting AT the opening paren.

    Respects nesting and quotes, so array_map('absint', array_filter($x, 'is_numeric')) yields two
    arguments and not four.
    """
    if not text.startswith("("):
        return []
    depth, cur, out, quote = 0, [], [], ""
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote and (len(cur) < 2 or cur[-2] != "\\"):
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            cur.append(ch)
            continue
        if ch in "([{":
            depth += 1
            if depth == 1:
                continue
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                out.append("".join(cur))
                return out
        if depth == 1 and ch == ",":
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out
_RCE_ORDER = {"CRITICAL": 0, "HIGH": 1, "MED": 2}

# An allowlist on the callable is the same negative-control class as the upload whitelist: it is
# what most correct code does, and flagging it would drown the axis.
RE_CALLABLE_ALLOWLIST = re.compile(
    r"""(in_array|array_key_exists|isset|method_exists|function_exists|is_callable|switch)\s*\(""", re.I)
# `$this->$method()` / `$obj->$m()` is a method dispatch, not a free function call; it is bounded by
# the class, so it ranks lower than a bare $fn().
RE_METHOD_DISPATCH = re.compile(r"""->\s*\$\w+\s*\(""")
RE_PHP_WRITE = re.compile(
    r"""(file_put_contents|fwrite|fputs)\s*\([^;]*\.\s*(?:['"]\.?php['"]|\$\w*ext)""", re.I)


def axis_rce(root, st):
    print("--- rce (code execution reached by a request, allowlists excluded) ---")
    rows = []
    for func, lines in st["bodies"].items():
        blob = "\n".join(r for _rel, _l, r, _s in lines)
        allowlisted = bool(RE_CALLABLE_ALLOWLIST.search(blob))
        for rel, lineno, raw, s in lines:
            for sev, label, cpos, rx in RCE_SINKS:
                m = rx.search(s)          # match on the STRIPPED line: no hits inside strings
                if not m:
                    continue
                if label == "variable function call" and RE_METHOD_DISPATCH.search(raw):
                    sev = "MED"            # $this->$m() is bounded by the class
                # extract() names its own source on the line, so it needs no backward trace
                if label.startswith("extract"):
                    rows.append((sev, label, "REQUEST", func, rel, lineno, allowlisted,
                                 raw.strip()[:130]))
                    break
                if cpos == "self":
                    # For `$cb()` / `new $cls()` the callable IS the matched variable, not an
                    # argument - the argument list of a bare $cb() is usually empty.
                    targets = [m.group(1)]
                else:
                    args = split_args(raw[m.end() - 1:])
                    if cpos is None:
                        chosen = args                       # eval/shell: the whole call is payload
                    elif len(args) > cpos:
                        chosen = [args[cpos]]               # only the callable position
                    else:
                        chosen = []
                    targets = [mv.group(1) for a in chosen
                               for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", a[:200])]
                srcs = []
                for v in targets:
                    if v in ("this", "wpdb"):
                        continue
                    got = classify_sql_var(v, func, st)
                    if got:
                        srcs.append(got)
                if not srcs:
                    break
                worst = min(srcs, key=lambda x: _SQLI_ORDER.get(x, 9))
                rows.append((sev, label, worst, func, rel, lineno, allowlisted, raw.strip()[:130]))
                break
    rows.sort(key=lambda r: (_RCE_ORDER.get(r[0], 9), 0 if not r[6] else 1))
    out = []
    if not rows:
        print("    (none)")
    for sev, label, src, func, rel, lineno, allowlisted, snip in rows[:20]:
        guard = guard_label(func, st)
        tags = sorted(reach_of(func, st)) or ["?"]
        # An allowlist, or a capability check, drops it out of the starred set - but it is still
        # printed, because "looked at it, it is gated" is a coverage statement worth keeping.
        star = not allowlisted and not guarded(func, st) and _RCE_ORDER.get(sev, 9) <= 1
        print("    [%-8s %-24s %-17s %s] %s (%s:%s) reach=%s%s" % (
            sev, label, src, guard, func, rel, lineno, ",".join(tags),
            "  ALLOWLISTED" if allowlisted else ("  <<<" if star else "")))
        print("        %s" % snip)
        if star:
            out.append((sev, label, src, func, rel, lineno, snip))
    return out


# =================================================================== axis 6: authentication bypass
# The last High-Threat type without an axis (Wordfence install floor >= 25, so the bands we scan
# never fail it on installs).  The generic engines see wp_set_auth_cookie as a sink, but they cannot
# answer the two questions that decide it: is the user id ATTACKER-CHOSEN, and was a secret actually
# VERIFIED first?  Both need the backward trace and the function's own guard set.
#
# A nonce does NOT count as verification here.  A nonce is a CSRF token: it proves the request came
# from a page the user loaded, not that the user is who they claim to be.  Treating it as auth is
# the same G-2 mistake the nonce axis exists for, one level up.
# wp_signon() is NOT a bypass sink: it takes credentials and validates the password itself, so it
# is the correct login API, not a way around one. Listing it here flagged fluid-checkout's ordinary
# WooCommerce login form. It belongs on the VERIFY side.
RE_LOGIN_SINK = re.compile(
    r"""(wp_set_auth_cookie|wp_set_current_user)\s*\(""", re.I)
RE_AUTH_VERIFY = re.compile(
    r"""(wp_check_password|wp_authenticate|wp_signon|check_password|password_verify|hash_equals|"""
    r"""wp_verify_user_request_key|is_email_verified|wp_hash_password)\s*\(""", re.I)
RE_USER_LOOKUP = re.compile(r"""(get_user_by|get_userdata|get_user_by_email)\s*\(""", re.I)
# `==` / `!=` / `===` on something named like a secret. hash_equals exists precisely because a
# byte-compare on a token is a timing oracle, and in PHP a loose compare is also a type-juggling
# hole ("0e123" == "0e456" is true).
# The variable NAME is only half the test.  Matching on the name alone flagged three real plugins
# on `$useracces_token != ""` (an emptiness check), `$maxTokens !== null` and `$code !== 200` (an
# HTTP status).  What makes a comparison a bypass is that the OTHER side is attacker-supplied, so
# the right-hand side has to carry a variable that traces back to the request - a literal ""/null/
# number/bool means the line is a presence check, not an authentication decision.
RE_LOOSE_SECRET_CMP = re.compile(
    r"""\$(\w*(?:token|key|secret|hash|otp|code|signature|sig|password|passwd|pwd)\w*)\s*"""
    r"""(===|==|!=|!==)\s*(.+?)\s*(?:\)|;|\|\||&&|$)""", re.I)
RE_INERT_RHS = re.compile(
    r"""^(?:''|""|null|true|false|-?\d+(?:\.\d+)?|array\s*\(\s*\)|\[\s*\])$""", re.I)
# `foreach ($things as $key => $value)` binds $key to an ARRAY KEY, not to a credential. The
# secret-name pattern above matches on substrings, so bare `$key` - one of the most common
# identifiers in PHP - looked like a secret every time it was compared. Measured 2026-08-05 on
# wonderplugin-slider-lite, which was starred HIGH "secret compared with == not hash_equals" for
#     foreach ($languages as $key => $lang) { if ($key == $default_lang) ... }
# and for `$key == 'customjs'`. Neither is an authentication decision. A variable bound as a
# foreach key ANYWHERE in the same function is excluded; a genuine secret is not also a loop key.
RE_FOREACH_KEY = re.compile(r"""foreach\s*\([^)]*?\bas\s*&?\s*\$(\w+)\s*=>""", re.I)


# ---------------------------------------------------------------- ssrf axis
# §H-1: in WordPress the test is exactly one thing - was the SAFE variant used?
# wp_remote_get() does NOT validate. Only wp_safe_remote_*() sets reject_unsafe_urls, which runs
# wp_http_validate_url(): it resolves the host and blocks private/loopback IPs and restricts the
# port to 80/443/8080. cURL / fsockopen / file_get_contents have no protection at all.
#
# The destination is what matters, NOT the body. `wp_remote_post($FIXED_URL, ['body' => $_POST[x]])`
# is CWE-862 with an outbound side effect, not CWE-918 - mislabelling it costs two venues, because
# Patchstack and Wordfence both exclude SSRF explicitly. That distinction is the whole point of this
# axis: the generic engines flag the call, and cannot tell which argument the request reached.
SSRF_FETCHERS = [
    # (severity, label, url-arg index, regex).  index 0 = first argument is the URL.
    ("HIGH", "wp_remote_* (no validation)", 0, re.compile(
        r"""\bwp_remote_(?:get|post|head|request)\s*\(""", re.I)),
    ("HIGH", "raw cURL", None, re.compile(
        r"""curl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,""", re.I)),
    ("HIGH", "fsockopen / stream", 0, re.compile(
        r"""\b(?:fsockopen|stream_socket_client)\s*\(""", re.I)),
    # file_get_contents() is deliberately ABSENT, for the same reason §H-1 keeps getimagesize()
    # out: the local-path form dominates so heavily that including it makes the axis noise.
    # Measured on first run - wp-staging's `file_get_contents($fullPath)` (a filesystem path) and
    # surecart's `file_get_contents('php://input')` (reading the request body) both came up as
    # "SSRF", and neither is one.  There is also a venue reason: fetching a URL this way needs
    # allow_url_fopen, and Wordfence lists "vulnerabilities requiring unsafe PHP configuration
    # changes (e.g. enabling allow_url_fopen)" as a common false positive.  A URL read through
    # file_get_contents is a manual-review shape, not a ranked candidate.
]
# Using any of these means core validated the destination -> not an internal-network SSRF.
RE_SSRF_SAFE = re.compile(
    r"""\bwp_safe_remote_(?:get|post|head|request)\s*\(|\bwp_http_validate_url\s*\(""", re.I)
# A destination built from these is the plugin's own, not the attacker's.
RE_SSRF_FIXED_DEST = re.compile(
    r"""\b(?:home_url|site_url|admin_url|plugins_url|rest_url|content_url|includes_url)\s*\(""", re.I)
# §H-7b: the ONLY SSRF shape Patchstack has accepted is one where the fetched body comes BACK to
# the caller (read-SSRF with concrete impact). Measured A/B on two real submissions: privilege was
# not what separated them, body-return was. So this is the axis's ranking signal.
RE_SSRF_BODY_RETURN = re.compile(
    r"""wp_remote_retrieve_body\s*\(|curl_exec\s*\(|->\s*getBody\s*\(""", re.I)
RE_SSRF_ECHOES = re.compile(
    r"""\b(?:wp_send_json(?:_success|_error)?|echo|print|printf|die|exit)\s*[\s(]""", re.I)


def axis_ssrf(root, st):
    print("--- ssrf (unsafe fetcher x attacker-controlled DESTINATION x body returned) ---")
    rows = []
    for func, lines in st["bodies"].items():
        blob = "\n".join(r for _rel, _l, r, _s in lines)
        # download_url() is wp_safe_remote_get() underneath (§H-1); its value is as the head of an
        # upload chain, which is the upload axis's job, not this one.
        body_returns = bool(RE_SSRF_BODY_RETURN.search(blob) and RE_SSRF_ECHOES.search(blob))
        for rel, lineno, raw, s in lines:
            if RE_SSRF_SAFE.search(s):
                continue                       # core validated this destination
            for sev, label, argpos, rx in SSRF_FETCHERS:
                m = rx.search(s)
                if not m:
                    continue
                if argpos is None:             # curl_setopt(...CURLOPT_URL, <dest>)
                    dest = raw[m.end():]
                else:
                    args = split_args(raw[m.end() - 1:])
                    dest = args[argpos] if len(args) > argpos else ""
                if not dest or RE_SSRF_FIXED_DEST.search(dest):
                    break                      # plugin's own URL - not a destination the attacker picks
                srcs = []
                # A superglobal used DIRECTLY as the destination has no local variable to trace -
                # `curl_setopt($ch, CURLOPT_URL, $_POST['endpoint'])` is the commonest raw-cURL
                # shape and the first cut of this axis missed all of it, because classify_sql_var
                # resolves *variables* and "$_POST" is not one.
                for lbl, rxs in UNSLASHED_SOURCES:
                    if rxs.search(dest):
                        srcs.append(lbl)
                if RE_SLASHED_SRC.search(dest):
                    # slashing is irrelevant here: escaping quotes does not make a URL safe.
                    srcs.append("SLASHED-REQUEST")
                for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", dest[:200]):
                    v = mv.group(1)
                    if v in ("this", "wpdb") or v.startswith("_"):
                        continue
                    got = classify_sql_var(v, func, st)
                    if got:
                        srcs.append(got)
                if not srcs:
                    break                      # destination is a literal/constant -> not SSRF
                worst = min(srcs, key=lambda x: _SQLI_ORDER.get(x, 9))
                rows.append((sev, label, worst, func, rel, lineno, body_returns,
                             raw.strip()[:130]))
                break
    rows.sort(key=lambda r: (0 if r[6] else 1, _SQLI_ORDER.get(r[2], 9)))
    out = []
    if not rows:
        print("    (none)")
    for sev, label, src, func, rel, lineno, body_returns, snip in rows[:20]:
        guard = guard_label(func, st)
        tags = sorted(reach_of(func, st)) or ["?"]
        # Starred = unguarded AND the response body comes back. Without body-return it is still a
        # real SSRF worth reporting, but it is a WPScan-only one (§H-7b), so it does not get to
        # block the round gate - the same "printed, not starred" rule the other axes use.
        star = not guarded(func, st) and body_returns
        print("    [%-4s %-28s %-17s %s] %s (%s:%s) reach=%s%s%s" % (
            sev, label, src, guard, func, rel, lineno, ",".join(tags),
            "  BODY-RETURNED" if body_returns else "  blind(no body back)",
            " <<<" if star else ""))
        print("        %s" % snip)
        if star:
            out.append((sev, label, src, func, rel, lineno, snip))
    return out


# A user id that the handler MINTED is not a user id the caller chose. Ordinary registration is
#     $user_id = wp_create_user( $_POST['name'], $_POST['pass'], $_POST['email'] );
#     wp_set_auth_cookie( $user_id, true );
# and the variable tracer correctly reports $user_id as request-derived - the arguments ARE request
# values - which made the axis call every registration form a "login as request-chosen user".
# Measured 2026-08-05 on sensei-lms (nonce-gated registration, 9,000 installs): the attacker is
# logged in as the account they just created for themselves, which is what registration means.
# The distinction that matters for CWE-287 is whether the caller PICKS the identity, so an id
# returned by a creation call breaks the chain.
RE_ID_MINTING = re.compile(
    r"""=\s*(?:wp_create_user|wp_insert_user|register_new_user|wp_update_user)\s*\(""", re.I)


def minted_identity(var: str, func: str, st) -> bool:
    """Was `$var` assigned from a call that CREATES the account, rather than read from input?"""
    pat = re.compile(r"""\$""" + re.escape(var) + r"""\s*""")
    for _rel, _l, raw, s in body(func, st):
        if pat.match(s.strip()) and RE_ID_MINTING.search(s):
            return True
    return False


def axis_authbypass(root, st):
    print("--- authbypass (who the site thinks you are, decided by a request) ---")
    rows = []
    for func, lines in st["bodies"].items():
        blob = "\n".join(r for _rel, _l, r, _s in lines)
        verifies = bool(RE_AUTH_VERIFY.search(blob))
        loop_keys = {m.group(1) for m in RE_FOREACH_KEY.finditer(blob)}
        for rel, lineno, raw, s in lines:
            m = RE_LOGIN_SINK.search(s)
            if m:
                args = split_args(raw[m.end() - 1:])
                srcs = []
                for a in args[:1] or [""]:
                    for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", a[:200]):
                        if minted_identity(mv.group(1), func, st):
                            continue      # the id was MINTED here, not chosen by the caller
                        got = classify_sql_var(mv.group(1), func, st, casts_sanitize=False)
                        if got:
                            srcs.append(got)
                if srcs:
                    rows.append(("CRITICAL", "login as request-chosen user",
                                 min(srcs, key=lambda x: _SQLI_ORDER.get(x, 9)),
                                 verifies, func, rel, lineno, raw.strip()[:130]))
                    continue
                # Same exemption as above, or the row just demotes from CRITICAL to HIGH and the
                # false positive survives: a registration handler looks up the account it has just
                # created (get_user_by('id', $new_id)) and has no password check BECAUSE there is
                # no existing password to check.
                minted = any(minted_identity(mv.group(1), func, st)
                             for a in (split_args(raw[m.end() - 1:])[:1] or [""])
                             for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", a[:200]))
                if RE_USER_LOOKUP.search(blob) and not verifies and not minted:
                    rows.append(("HIGH", "login after lookup, nothing verified", "LOOKUP",
                                 verifies, func, rel, lineno, raw.strip()[:130]))
                continue
            mc = RE_LOOSE_SECRET_CMP.search(s)
            if mc and "hash_equals" not in raw:
                if mc.group(1) in loop_keys:
                    continue        # an array key from foreach, not a credential (RE_FOREACH_KEY)
                rhs = mc.group(3).strip()
                if RE_INERT_RHS.match(rhs):
                    continue        # presence/status check, not an authentication decision
                other = None
                if RE_SLASHED_SRC.search(rhs) or any(rx.search(rhs) for _l, rx in UNSLASHED_SOURCES):
                    other = "REQUEST"
                else:
                    for mv in re.finditer(r"""\$([A-Za-z_]\w*)""", rhs):
                        got = classify_sql_var(mv.group(1), func, st, casts_sanitize=False)
                        if got and got != "STORED(2nd-order)":
                            other = got
                            break
                if not other:
                    continue        # the other side is not attacker-supplied
                sev = "HIGH" if mc.group(2) in ("==", "!=") else "MED"
                rows.append((sev, "secret compared with %s not hash_equals" % mc.group(2),
                             other, verifies, func, rel, lineno, raw.strip()[:130]))
    order = {"CRITICAL": 0, "HIGH": 1, "MED": 2}
    rows.sort(key=lambda r: (order.get(r[0], 9), 0 if not r[3] else 1))
    out = []
    if not rows:
        print("    (none)")
    for sev, label, src, verifies, func, rel, lineno, snip in rows[:20]:
        tags = sorted(reach_of(func, st)) or ["?"]
        star = not verifies and not guarded(func, st) and order.get(sev, 9) <= 1
        print("    [%-8s %-42s %-12s] %s (%s:%s) reach=%s%s%s" % (
            sev, label, src, func, rel, lineno, ",".join(tags),
            "  verifies-a-secret" if verifies else "", "  <<<" if star else ""))
        print("        %s" % snip)
        if star:
            out.append((sev, label, src, func, rel, lineno, snip))
    return out


# ============================================ axis 7+8: nonce provenance x write power
# Formerly scripts/_nonce_provenance_20260801.py and scripts/_nonce_write_axis_20260802.py.
# Two questions whose INTERSECTION is the only interesting part:
#   reachability : who can obtain the guard?   NO-GUARD > PUBLIC > ANY-LOGGED-IN? > gated
#   write power  : what does the handler do?   CRITICAL > HIGH > MED > DISPATCH > (read-only)
PUBLIC_HOOKS = {"wp_enqueue_scripts", "wp_head", "wp_footer", "wp_print_footer_scripts",
                "wp_print_scripts", "template_redirect", "loop_start", "the_content"}
ANY_LOGGED_IN_HOOKS = {"admin_enqueue_scripts", "admin_notices", "admin_head",
                       "admin_print_scripts", "admin_print_footer_scripts", "admin_footer",
                       "all_admin_notices", "admin_bar_menu"}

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
    # Matching only the `$wpdb` handle misses every plugin that opens its own connection, and it
    # missed the worst handler in wp-clone-by-wp-academy: the site-wide search-and-replace runs
    # `$wpcdb->query( 'UPDATE ' . $table . ... )` through a bundled mysqli wrapper.  Raising the hop
    # depth alone made that handler star for the WRONG reason (it found the plugin's log file
    # writer two hops out).  Keyed on the SQL statement rather than the handle, so any DB object
    # counts; CREATE TABLE is deliberately absent because dbDelta() on activation is not a finding.
    ("HIGH", "SQL write (non-$wpdb handle)", re.compile(
        r"""['"]\s*(?:UPDATE|DELETE\s+FROM|INSERT\s+INTO|REPLACE\s+INTO|TRUNCATE\s+TABLE|"""
        r"""DROP\s+TABLE|ALTER\s+TABLE)\b""", re.I)),
    ("MED", "fixed option / meta write", re.compile(
        r"""(?:update_option|add_option|delete_option)\s*\(\s*['"]|"""
        r"""(update_post_meta|delete_post_meta|add_post_meta|set_transient)\s*\(""", re.I)),
    ("DISPATCH", "runtime-decided call", re.compile(
        r"""(do_shortcode|call_user_func|call_user_func_array)\s*\(\s*['"]?\s*[\$'\[]|"""
        r"""(?:apply_filters|do_action)\s*\(\s*\$""", re.I)),
]
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MED": 2, "DISPATCH": 3}

# Patchstack accepts Broken Access Control only when it reaches "significant or sensitive objects -
# e.g. API keys or secrets (with demonstrated impact), password hashes, or backup / SQL files".  An
# unauthenticated write on its own is not enough, and that condition is precisely what closed most
# of the BAC findings in rounds 1-5.  These patterns are guard_sweep.py's, deliberately copied
# rather than the whole tool imported: guard_sweep keeps its own 3-hop sweep and its own tests, but
# the one signal that decides VENUE belongs on the row itself.  A SIGHT, not a verdict - the
# "demonstrated impact" half is always a manual call.
from .sensitive import SENSITIVE_RE  # noqa: E402  (single definition, shared with guard_sweep)


def reaches_sensitive(func, st, max_depth=2):
    """Does this handler touch a credential, a password hash, or a backup - within 2 hops?"""
    for f, path in _walk(func, st, lambda x: st["calls"].get(x, ()), max_depth):
        for _rel, _l, raw, _s in body(f, st):
            for rx, label in SENSITIVE_RE:
                if rx.search(raw):
                    return " -> ".join([p + "()" for p in path[1:]] + [label])
    return None
REACH_ORDER = {"NO-GUARD": 0, "PUBLIC": 1, "ANY-LOGGED-IN?": 2, "gated?": 3, "no-mint-found": 4}


def mint_reach(func, st, max_depth=2):
    """Where is this nonce minted from, i.e. who ends up able to read it?

    A function that is itself hooked stops the walk: its own hook decides the reach, and looking
    past it at whoever else calls it would understate the guard.
    """
    if not func:
        return "unhooked/inline"
    seen, frontier, best = set(), [(func, None)], None
    for _ in range(max_depth + 1):
        nxt = []
        for f, via in frontier:
            if f in seen:
                continue
            seen.add(f)
            hs = st["hooks"].get(f, set())
            if hs & PUBLIC_HOOKS:
                return "PUBLIC" if via is None else "PUBLIC(via %s)" % via
            if hs & ANY_LOGGED_IN_HOOKS:
                if best is None:
                    best = "ANY-LOGGED-IN?" if via is None else "ANY-LOGGED-IN?(via %s)" % via
                continue
            if hs:
                if via is None:
                    return "other-hook"
                continue
            for up in sorted(st["callers"].get(f, ())):
                if up in st["bodies"] and up not in seen:
                    nxt.append((up, via or up))
        if not nxt:
            break
        frontier = nxt
    return best or "unhooked/inline"


# How many call hops writes_of() follows out of a handler.  Was 1, raised to 2 on 2026-08-05 after
# the wp-clone round: `wpa_wpc_ajax_search_n_replace` (site-wide DB search-and-replace, the worst
# handler in the plugin) went UNSTARRED because its write sits at
#     handler -> wpa_safe_replace_wrapper -> icit_srdb_replacer -> $wpcdb->query('UPDATE ...')
# Measured over 120 downloaded plugins (scripts/_measure_write_hops.py) BEFORE changing it:
#     hops   starred   printed rows
#      1        56          371
#      2        67          385
#      3        69          391
# So 1 -> 2 buys 11 more starred handlers for 4% more printed rows - about +1.8 candidates on a
# 20-target round.  3 was measured and rejected: 2 more starred handlers over 120 plugins for
# another 7% of write lines to read, because a write four calls out of an AJAX entry point is
# nearly always the plugin's own generic storage layer rather than something the handler chose.
# Caveat worth keeping: the FIRST run of this measurement said 1 -> 2 cost +23 starred, and half of
# that was phantom rows from the nondeterministic-walker bug that _walk() documents.  The tool was
# measuring its own defect.
# Regression tests: scripts/tests/test_axes_walk.py (depth is a real budget in both directions).
WRITE_HOPS = 2


def writes_of(func, st, max_hops=None):
    """Write sinks reachable from this handler, following calls up to WRITE_HOPS deep.

    Returns (severity, label, rel, line, snippet, path) where `path` is the call chain from the
    handler down to the function containing the write - with more than one hop, naming only the
    innermost function ("via icit_srdb_replacer") hides which of the handler's own calls led there,
    which is the first thing a reviewer needs.
    """
    max_hops = WRITE_HOPS if max_hops is None else max_hops
    out = []
    for f, path in _walk(func, st, lambda x: st["calls"].get(x, ()), max_hops):
        for rel, lineno, raw, _s in body(f, st):
            for sev, label, rx in WRITE_SINKS:
                if rx.search(raw):
                    out.append((sev, label, rel, lineno, raw.strip()[:120], path))
                    break
    return out


def axis_nonce(root, st):
    print("--- nonce x write (who can obtain the guard, and what does it write) ---")
    by_action = {}
    for act, rel, lineno, func in st["mints"]:
        by_action.setdefault(act, []).append((rel, lineno, func))
    verified_funcs = {f for _, _, _, f in st["verifies"]}

    rows, seen = [], set()
    # (a) handlers that verify a nonce but never check a capability
    for act, rel, lineno, func in st["verifies"]:
        if has_cap(func, st) or (act, func) in seen:
            continue
        seen.add((act, func))
        sites = by_action.get(act, [])
        verdicts = [mint_reach(mf, st) for _, _, mf in sites]
        reach = ("PUBLIC" if any(v.startswith("PUBLIC") for v in verdicts) else
                 "ANY-LOGGED-IN?" if any(v.startswith("ANY-LOGGED-IN") for v in verdicts) else
                 "no-mint-found" if not sites else "gated?")
        rows.append((reach, func, act, rel, lineno, sites, writes_of(func, st)))
    # (b) entry points with NO guard at all - strictly worse than a leaked nonce, and the
    #     round-4 version could not see them because it only walked verifies.
    for func, entries in st["entries"].items():
        if has_cap(func, st) or func in verified_funcs:
            continue
        # A callback whose body is not in this plugin (core's wp_ajax_install_plugin aliased under
        # a new action name) runs its own capability check; judging it here is the G-4
        # HANDLER-NOT-FOUND mistake.
        if func not in st["bodies"]:
            continue
        loc = st["owner"].get(func, ("?", 0, None))
        rows.append(("NO-GUARD", func, ",".join(sorted(entries)), loc[0], loc[1], [],
                     writes_of(func, st)))

    rows.sort(key=lambda r: (min([SEVERITY_ORDER[s] for s, *_ in r[6]], default=9),
                             REACH_ORDER.get(r[0], 9)))
    out, printed = [], 0
    for reach, func, act, rel, lineno, sites, w in rows:
        if not w and reach in ("gated?", "no-mint-found"):
            continue  # read-only AND not obviously reachable: nothing to say
        sev = min([SEVERITY_ORDER[s] for s, *_ in w], default=9)
        tag = "READ-ONLY" if not w else min(w, key=lambda x: SEVERITY_ORDER[x[0]])[0]
        sensitive = reaches_sensitive(func, st)
        star = (sev <= 1 or sensitive) and reach in ("NO-GUARD", "PUBLIC", "ANY-LOGGED-IN?")
        print("    [%s | %s] %s  (%s:%s)  guard=%s%s%s" % (
            reach, tag, func, rel, lineno, act,
            "  SENSITIVE: " + sensitive if sensitive else "", " <<<" if star else ""))
        for mrel, mline, mfunc in sites:
            print("        minted %s:%s in %s [%s]" % (mrel, mline, mfunc or "?", mint_reach(mfunc, st)))
        for s2, label, wrel, wline, snip, wpath in sorted(w, key=lambda x: SEVERITY_ORDER[x[0]])[:6]:
            where = "" if len(wpath) <= 1 else " (via %s)" % " -> ".join(wpath[1:])
            print("        WRITE %-8s %-22s %s:%s%s  %s" % (s2, label, wrel, wline, where, snip))
        if star:
            out.append((reach, tag if not sensitive else tag + "+SENSITIVE",
                        func, rel, lineno, act, w))
        printed += 1
    if not printed:
        print("    (nothing with a reachable guard and a write sink)")
    return out


AXES = {"sqli": axis_sqli, "xss": axis_xss, "upload": axis_upload, "poi": axis_poi,
        "rce": axis_rce, "ssrf": axis_ssrf, "authbypass": axis_authbypass,
        "nonce": axis_nonce}


# ---------------------------------------------------------------- pipeline entry point
# Only STARRED rows become Findings.  The rest stay in the printed output as "looked at it, does
# not qualify" - promoting all of them would roughly triple what the gate demands be closed each
# round without a matching gain in signal (measured 2026-08-04: 44 starred vs ~100 total rows over
# 20 plugins, and both of that round's confirmed findings were starred).
_AXIS_CLASS = {
    "sqli": "sql_injection",
    "xss": "xss",
    "upload": "file_upload",
    "poi": "php_object_injection",
    "rce": "rce",
    "ssrf": "ssrf",
    "authbypass": "auth_bypass",
    "nonce": "broken_access_control",
}
_AXIS_SEVERITY = {
    "sqli": "high", "xss": "medium", "upload": "high",
    "poi": "high", "rce": "critical", "ssrf": "high",
    "authbypass": "critical", "nonce": "medium",
}


def _finding(slug, version, rel, line, axis, sink, code, message, guards, source=""):
    return Finding(
        plugin=slug, version=version, file=rel.replace("\\", "/"), line=int(line or 0),
        vuln_class=_AXIS_CLASS[axis], engine="axes", sink=sink, source=source,
        code=(code or "")[:400], sanitized=False, guards=guards,
        severity_hint=_AXIS_SEVERITY[axis], message=message,
        rule_id="axes/%s" % axis,
    )


def scan_tree(root: Path, slug: str, version: str, quiet: bool = True) -> list[Finding]:
    """engine 7: run all eight axes over one plugin, return the starred rows as Findings.

    Silent by default - the pipeline prints its own one-line summary.  Never raises: an axis
    crashing must not take down a bulk run (same contract as engine 1b).
    """
    import contextlib
    import io

    root = Path(root)
    out: list[Finding] = []
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf if quiet else sys.stdout):
            st = scan(root)
            for src, quoted, func, rel, line, var, snip in axis_sqli(root, st):
                if not (_SQLI_ORDER.get(src, 9) <= 1 or not quoted):
                    continue
                out.append(_finding(
                    slug, version, rel, line, "sqli", "$wpdb->query", snip,
                    "axis sqli: $%s reaches an unprepared query from %s in %s context - "
                    "wp_magic_quotes does not cover this shape" % (var, src, "quoted" if quoted else "UNQUOTED"),
                    ["cap:CAP" if has_cap(func, st) else "cap:none"], source=src))
            for s2, sitewide, func, rel, line, key, tags, snip in axis_xss(root, st):
                if not sitewide:
                    continue
                out.append(_finding(
                    slug, version, rel, line, "xss", "echo", snip,
                    "axis xss: unescaped %s value rendered site-wide (reach=%s, key=%s)"
                    % (s2, ",".join(tags), key), ["render:site-wide"]))
            for kind, cap, label, tags, func, note in axis_upload(root, st):
                if cap or _UPLOAD_ORDER.get(kind, 9) > 2:
                    continue
                loc = st["owner"].get(func, ("?", 0, None))
                out.append(_finding(
                    slug, version, loc[0], loc[1], "upload", kind, note,
                    "axis upload: %s in %s (reach=%s) - %s" % (kind, func, ",".join(tags), note),
                    ["guard:" + label]))
            poi_gadget, _why = gadget_surface(root, st)
            for kind, psrc, label, is_g, func, rel, line, key, snip in axis_poi(root, st):
                if is_g or kind not in ("READ-REQUEST", "WRITER"):
                    continue
                if kind == "WRITER" and not poi_gadget:
                    continue  # nothing in this plugin could fire the smuggled object
                out.append(_finding(
                    slug, version, rel, line, "poi", kind, snip,
                    "axis poi: %s from %s reaches a maybe_unserialize store (key=%s, guard=%s)"
                    % (kind, psrc, key, label), ["guard:" + label], source=psrc))
            for sev, label, rsrc, func, rel, line, snip in axis_rce(root, st):
                out.append(_finding(
                    slug, version, rel, line, "rce", label, snip,
                    "axis rce: %s (%s) reached from %s in %s - no allowlist and no capability check"
                    % (label, sev, rsrc, func), ["sev:" + sev], source=rsrc))
            for sev, label, ssrc, func, rel, line, snip in axis_ssrf(root, st):
                out.append(_finding(
                    slug, version, rel, line, "ssrf", label, snip,
                    "axis ssrf: %s reaches an unvalidated %s from %s in %s, and the fetched body "
                    "is returned to the caller (read-SSRF - the only shape Patchstack has accepted, "
                    "see §H-7b)" % (ssrc, label, ssrc, func),
                    ["sev:" + sev, "body:returned"], source=ssrc))
            for sev, label, asrc, func, rel, line, snip in axis_authbypass(root, st):
                out.append(_finding(
                    slug, version, rel, line, "authbypass", label, snip,
                    "axis authbypass: %s (%s) from %s in %s - nothing verified a secret first "
                    "(a nonce is CSRF protection, not authentication)"
                    % (label, sev, asrc, func), ["sev:" + sev], source=asrc))
            for reach, tag, func, rel, line, act, w in axis_nonce(root, st):
                sink = w[0][1] if w else "read-only"
                out.append(_finding(
                    slug, version, rel, line, "nonce", sink, (w[0][4] if w else ""),
                    "axis nonce: handler %s is [%s | %s] with guard=%s and no capability check"
                    % (func, reach, tag, act), ["reach:" + reach, "write:" + tag]))
    except Exception as e:  # noqa: BLE001 - an axis must never break a bulk run
        return [Finding(
            plugin=slug, version=version, file="", line=0, vuln_class="axes_error",
            engine="axes", sink="", source="", code="", sanitized=False,
            message="engine7 axes failed: %s" % e, rule_id="axes/error")]
    # Collapse to one row per fingerprint. The sqli axis reports per interpolated VARIABLE, so a
    # single injectable line yields three rows; the KB would dedupe them anyway (fingerprint is
    # plugin|version|file|line|class|sink) but the printed count would overstate what was found.
    seen_fp, deduped = set(), []
    for f in out:
        fp = f.fingerprint()
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        deduped.append(f)
    return deduped


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    axis = argv[0]
    if axis not in AXES and axis != "all":
        print("unknown axis %r; use %s|all" % (axis, "|".join(AXES)))
        return 2
    for arg in argv[1:]:
        root = Path(arg)
        print("=== %s ===" % root.name)
        if not root.is_dir():
            print("  MISSING")
            continue
        st = scan(root)
        for name in ([axis] if axis != "all" else list(AXES)):
            AXES[name](root, st)
        print()
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
