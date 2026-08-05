"""Regression tests for the three precision defects found in the 2026-08-05 round.

All three were STARRED or REPORTED rows on plugins that turned out to be clean. None of them
crashed anything; they just cost a reviewer's attention every round, which is the failure mode
that makes a scanner get ignored. Each test carries NEGATIVE controls, because the cheap way to
"fix" a false positive is to stop detecting the true positive next to it.
"""
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import axes                      # noqa: E402
from rt.precision import _url_is_hardcoded  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (("   " + detail) if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


# ------------------------------------------------------------------ 1. multi-line strings
MULTILINE_SQL = '''<?php
class Model {
    function create_table() {
        global $wpdb;
        $table_name = $wpdb->prefix . "things";
        $sql = "CREATE TABLE $table_name (
                  id mediumint(9) NOT NULL AUTO_INCREMENT,
                  name tinytext NOT NULL,
                  PRIMARY KEY  (id)
                )";
        dbDelta($sql);
    }
    function insert_row($name) {
        global $wpdb;
        $table_name = $wpdb->prefix . "things";
        $wpdb->query($wpdb->prepare("
                INSERT INTO $table_name (name, time)
                VALUES (%s, %s)", $name, current_time('mysql')));
    }
}
'''


def test_multiline_string_is_not_code():
    """A string spanning lines must not leave its continuation lines looking like code.

    wonderplugin-slider-lite was starred HIGH "variable function call" (the RCE axis) for
    `INSERT INTO $table_name (` sitting inside a multi-line SQL string. The plugin contains no
    variable function call at all. Same blindness lets a brace inside a string corrupt the
    function boundaries that every axis depends on.
    """
    lines = MULTILINE_SQL.splitlines()
    stripped = axes.strip_lit_stream(lines)

    var_call = re.compile(r"(?<![>\w])(?<!new\s)\$(\w+)\s*\(")
    hits = [(i + 1, lines[i].strip()) for i, s in enumerate(stripped) if var_call.search(s)]
    check("multi-line SQL body yields no 'variable function call'", not hits, f"hits={hits}")

    # the OLD per-line stripper is what missed it - proves the test targets the real defect
    old_hits = [i + 1 for i, ln in enumerate(lines) if var_call.search(axes.strip_lit(ln))]
    check("control: the per-line stripper DID see them (so this test is not vacuous)",
          bool(old_hits), f"old_hits={old_hits}")

    # NEGATIVE control: a genuine variable function call outside any string must still be seen.
    real = ['<?php', 'function f($cb) {', '    $fn = $_GET["c"];', '    $fn($_GET["a"]);', '}']
    real_stripped = axes.strip_lit_stream(real)
    check("NEGATIVE: a real $fn(...) outside a string is still detected",
          any(var_call.search(s) for s in real_stripped))

    # braces inside a multi-line string must not move the depth
    brace_src = ['<?php', 'function g() {', '    $s = "start {', '       still in string }', '    ";',
                 '    return 1;', '}']
    bs = axes.strip_lit_stream(brace_src)
    depth = sum(s.count("{") - s.count("}") for s in bs)
    check("braces inside a multi-line string do not disturb brace depth", depth == 0,
          f"net depth={depth}")

    # heredocs are strings too
    hd = ['<?php', '$sql = <<<SQL', 'SELECT * FROM $table (x)', '{ not a block }', 'SQL;',
          '$real = $cb($x);']
    hs = axes.strip_lit_stream(hd)
    check("heredoc body is blanked", not any(var_call.search(s) for s in hs[2:5]),
          f"{[s for s in hs[2:5]]}")
    check("code AFTER the heredoc is still parsed", bool(var_call.search(hs[5])))


# ------------------------------------------------------------------ 2. foreach key != secret
def test_foreach_key_is_not_a_secret():
    """`foreach ($x as $key => $v)` binds an array key, not a credential.

    The secret-name pattern matches substrings, so bare `$key` - among the most common PHP
    identifiers - looked like a secret every time it was compared. wonderplugin-slider-lite was
    starred HIGH for `$key == $default_lang` and `$key == 'customjs'`.
    """
    body = ("foreach ($languages as $key => $lang) {\n"
            "    if ($key == $default_lang) { array_unshift($list, $lang); }\n"
            "}\n")
    keys = {m.group(1) for m in axes.RE_FOREACH_KEY.finditer(body)}
    check("foreach key name is extracted", keys == {"key"}, f"keys={keys}")
    check("the comparison itself still matches the secret pattern (so exclusion is what saves it)",
          bool(axes.RE_LOOSE_SECRET_CMP.search("if ($key == $default_lang) {")))

    # by-reference and nested spacing forms
    for src, want in ((" foreach( $a as $token => $v ) {", {"token"}),
                      ("foreach ($a as $secret => &$v) {", {"secret"}),
                      ("foreach ($a as $v) {", set())):
        got = {m.group(1) for m in axes.RE_FOREACH_KEY.finditer(src)}
        check(f"foreach form parsed: {src.strip()[:34]}", got == want, f"got={got} want={want}")

    # NEGATIVE control: a real secret comparison must NOT be excluded just because some OTHER
    # loop in the function uses $key.
    real = ("foreach ($rows as $key => $row) { }\n"
            "if ($token != $_GET['t']) { die(); }\n")
    loop_keys = {m.group(1) for m in axes.RE_FOREACH_KEY.finditer(real)}
    mc = axes.RE_LOOSE_SECRET_CMP.search("if ($token != $_GET['t']) { die(); }")
    check("NEGATIVE: $token compare survives when only $key is a loop key",
          bool(mc) and mc.group(1) not in loop_keys)


# ------------------------------------------------------------------ 3. nested literal host
def test_literal_host_inside_a_nested_call():
    """`wp_remote_get(add_query_arg(..., 'https://literal'))` is not SSRF.

    The old arg pattern stopped at the inner call's open paren and returned just the function
    name, so the literal host was never seen. cf7-invisible-recaptcha was reported as an
    unauthenticated SSRF on the reCAPTCHA verify endpoint, where the caller controls only query
    parameters and cannot move the request off google.com.
    """
    cases = [
        ("cf7 shape: literal host inside add_query_arg", True,
         "$r = wp_remote_retrieve_body(wp_remote_get( add_query_arg( array("
         "'secret'=>$secret,'response'=>$response), "
         "'https://www.google.com/recaptcha/api/siteverify' ) ));"),
        ("literal directly in the call", True, 'wp_remote_get( "https://api.example.com/v1" );'),
        ("esc_url_raw around a literal", True,
         'wp_remote_post( esc_url_raw( "https://api.example.com/x" ), $args );'),
        # NEGATIVE controls - these are real candidates and must survive
        ("NEGATIVE: base URL is $_GET inside add_query_arg", False,
         "wp_remote_get( add_query_arg( array('a'=>1), $_GET['url'] ) );"),
        ("NEGATIVE: esc_url_raw around request data", False,
         "wp_remote_post( esc_url_raw( $_POST['cb'] ), $args );"),
        ("NEGATIVE: bare variable target", False, "wp_remote_get( $url );"),
    ]
    for name, want, code in cases:
        got = _url_is_hardcoded(code, [code], 0)
        check(name, got == want, f"want={want} got={got}")


print("\ncase: multi-line strings must not be parsed as code")
test_multiline_string_is_not_code()
print("\ncase: a foreach key is not a secret")
test_foreach_key_is_not_a_secret()
print("\ncase: a literal host inside a nested call is not SSRF")
test_literal_host_inside_a_nested_call()

print()
if FAILS:
    print(f"{len(FAILS)} FAILED: {FAILS}")
    raise SystemExit(1)
print("all precision-FP regression tests pass")
