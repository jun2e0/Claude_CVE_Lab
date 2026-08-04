"""Four VDP-class hunting axes (2026-08-04, band 5,000-50,000, seed 731018).

Rounds 1-5 of this band put every purpose-built tool into the *authorization* axis (round 4:
"who can read this nonce", round 5: "what does the handler behind it write").  That worked, and it
is also exactly why all six confirmed findings were authorization-class: the other VDP types only
ever got the generic engines plus greps.  The user asked for the same treatment for four classes
that the greps were demonstrably too coarse for.  Each axis below exists because the old sweep line
had a *named* blind spot, not because the class sounded interesting.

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

Reports HYPOTHESES only (protocol G-4).  Every row still has to be read and probed; several of the
patterns here are known to fire on correct code (an in_array() allowlist three lines above an
update_option($var) closed a CRITICAL row last round).

Usage:
    python scripts/_vdp_axes_20260804.py <axis> <plugin-dir> [<plugin-dir> ...]
    axis = sqli | xss | upload | poi | all
"""
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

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
    """Blank out string bodies and comments so brace counting is not fooled by "{$x}" or /* } */."""
    return RE_STRIP.sub(lambda m: " " * len(m.group(0)), s)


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
          "classes": {}, "magic": set(), "files": {}, "rest_perm": {}}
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
        for i, raw in enumerate(lines):
            s = strip_lit(raw)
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


def has_cap(func, st, depth=0, seen=None):
    """Capability check reachable from here, following the plugin's own guard wrappers (G-4).

    Kept transitive because ns-cloner-site-copier routes every handler through
    check_nonce() -> check_permissions() -> current_user_can(), two hops, and the first cut of the
    round-5 script reported all six of its handlers as unguarded without this.
    """
    seen = seen or set()
    if not func or func in seen or depth > 3:
        return False
    seen.add(func)
    if func in st["caps"]:
        return True
    for callee in st["calls"].get(func, ()):
        if callee in st["bodies"] and has_cap(callee, st, depth + 1, seen):
            return True
    return False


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
    if has_cap(func, st):
        return True
    p = st["rest_perm"].get(func)
    return bool(p) and p not in WEAK_PERMS


def reach_of(func, st, depth=0, seen=None):
    """Coarse reachability label for a function: how does a request get here?"""
    seen = seen or set()
    if not func or func in seen or depth > 2:
        return set()
    seen.add(func)
    tags = set()
    if func in st["entries"]:
        acts = st["entries"][func]
        tags.add("AJAX-NOPRIV" if any(a.startswith(("wp_ajax_nopriv_", "admin_post_nopriv_"))
                                      for a in acts) else "AJAX-AUTH")
    if func in st["shortcodes"]:
        tags.add("SHORTCODE")
    hs = st["hooks"].get(func, set())
    if hs & FRONTEND_HOOKS:
        tags.add("FRONTEND")
    if hs & ADMIN_HOOKS:
        tags.add("ADMIN")
    for up in st["callers"].get(func, ()):
        if up in st["bodies"]:
            tags |= reach_of(up, st, depth + 1, seen)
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


def classify_sql_var(var, func, st, depth=0):
    """Where did $var come from?  Worst wins.  Follows one call hop for parameters."""
    best = None
    rank = {"REST-PARAM": 0, "FILES": 0, "RAW-BODY": 0, "HEADERS": 0,
            "UNSLASHED-REQUEST": 1, "STORED(2nd-order)": 2, "SLASHED-REQUEST": 3}
    asn = re.compile(r"""\$%s\s*(?:\[[^\]]*\])?\s*(?:=|\.=)[^=]""" % re.escape(var))
    fe = re.compile(r"""foreach\s*\([^)]*as\s*(?:\$\w+\s*=>\s*)?\$%s\b""" % re.escape(var))
    for rel, lineno, raw, _s in body(func, st):
        if not (asn.search(raw) or fe.search(raw)):
            continue
        rhs = raw.split("=", 1)[1] if "=" in raw else raw
        if RE_CAST_SAFE.search(rhs):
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
                            sub = classify_sql_var(v2, func, st, depth + 1)
                            if sub and (cand is None or rank[sub] < rank[cand]):
                                cand = sub
        if cand and (best is None or rank[cand] < rank[best]):
            best = cand
    if best is None and depth < 2:
        # a parameter: look at what the callers pass
        for up in list(st["callers"].get(func, ()))[:6]:
            if up in st["bodies"]:
                for _rel, _ln, raw, _s in body(up, st):
                    if func + "(" in raw:
                        for label, rx in UNSLASHED_SOURCES:
                            if rx.search(raw):
                                return label
                        if RE_UNSLASH.search(raw):
                            return "UNSLASHED-REQUEST"
                        if RE_SLASHED_SRC.search(raw) and not RE_CAST_SAFE.search(raw):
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
    order = {"REST-PARAM": 0, "FILES": 0, "RAW-BODY": 0, "HEADERS": 0,
             "UNSLASHED-REQUEST": 1, "SLASHED-REQUEST": 2, "STORED(2nd-order)": 3}
    rows.sort(key=lambda r: (order.get(r[0], 9), r[3], r[4]))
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
        star = " <<<" if (order.get(src, 9) <= 1 or not quoted) else ""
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
    order = {"BLACKLIST-UPLOAD": 0, "TEST_TYPE=false": 1, "NO-EXT-CHECK": 2,
             "DELETE-NO-PATH-GUARD": 3, "READ/INCLUDE-NO-PATH-GUARD": 4}
    rows.sort(key=lambda r: (0 if not r[1] else 1, order.get(r[0], 9)))
    if not rows:
        print("    (none)")
    for kind, cap, label, tags, func, note in rows[:20]:
        loc = st["owner"].get(func, ("?", 0, None))
        star = " <<<" if (not cap and order.get(kind, 9) <= 2) else ""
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
    order = {"READ-REQUEST": 0, "WRITER": 1, "READ-STORED": 2}
    rows.sort(key=lambda r: (order.get(r[0], 9), 0 if not r[3] else 1))
    gadgets = sorted(st["magic"])[:6]
    vend = [str(p.relative_to(root)) for p in root.rglob("composer.json")][:3]
    libs = sorted(set(GADGET_LIBS.findall(" ".join(str(p) for p in root.rglob("*")))))[:8]
    if not rows:
        print("    (none)")
    for kind, src, label, is_g, func, rel, lineno, key, snip in rows[:20]:
        star = " <<<" if (kind in ("READ-REQUEST", "WRITER") and not is_g) else ""
        print("    [%-13s %-17s %-26s] %s (%s:%s) key=%s%s" % (
            kind, src, label, func, rel, lineno, key, star))
        print("        %s" % snip)
    print("    gadget surface: magic methods in plugin=%s | vendor libs=%s | composer=%s" % (
        gadgets or "none", libs or "none", vend or "none"))
    return rows


AXES = {"sqli": axis_sqli, "xss": axis_xss, "upload": axis_upload, "poi": axis_poi}


def main(argv):
    axis = argv[0]
    if axis not in AXES and axis != "all":
        print("unknown axis %r; use sqli|xss|upload|poi|all" % axis)
        return 2
    for arg in argv[1:]:
        root = Path(arg)
        print("=== %s ===" % root.name)
        if not root.is_dir():
            print("  MISSING")
            continue
        st = scan(root)
        for name in ([axis] if axis != "all" else ["sqli", "xss", "upload", "poi"]):
            AXES[name](root, st)
        print()
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
