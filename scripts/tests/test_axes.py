"""Both-direction validation for engine 7, the VDP-class axes (scripts/rt/axes.py).

A detector that only has positive tests is worth very little: the round-5 script passed its positive
control while silently reporting six non-existent unguarded handlers in ns-cloner-site-copier,
because nothing checked that correct code stays quiet.  So every case below is a PAIR -- one shape
that must be flagged and the sibling shape that must NOT be -- and the negatives are drawn from code
this project has already read and closed by hand:

  sqli    negative (1): a slashed $_POST inside quotes, i.e. the class that produced most of the 265
          manual FPs.  wp_magic_quotes() already escaped it.
  xss     negative: the same unescaped echo but on an admin-only screen (out of VDP scope), and an
          esc_html()'d front-end echo.
  upload  negative: user-submitted-posts' shape -- a positive extension whitelist plus
          getimagesize(), which is why 48 upload hits in round 2 produced nothing.
  poi     negative: gutena-forms' shape -- the writer always stores an array, so get_option() hands
          back an array and no object can be injected.

Run:  python scripts/tests/test_vdp_axes.py
"""
import io
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import axes as vdp

FIXTURES = {
    # ---------------------------------------------------------------- sqli
    "sqli_pos_rest.php": """<?php
class RestThing {
    public function register() {
        register_rest_route('x/v1', '/find', array('callback' => array($this,'find'),
            'permission_callback' => '__return_true'));
    }
    public function find($request) {
        global $wpdb;
        $name = $request->get_param('name');
        return $wpdb->get_results("SELECT * FROM {$wpdb->prefix}things WHERE name = '$name'");
    }
}
""",
    "sqli_pos_unslash.php": """<?php
function xx_search_handler() {
    global $wpdb;
    $term = wp_unslash($_POST['term']);
    $wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE label = '$term'");
}
add_action('wp_ajax_nopriv_xx_search', 'xx_search_handler');
""",
    "sqli_pos_files.php": """<?php
function xx_file_handler() {
    global $wpdb;
    $fn = $_FILES['up']['name'];
    $wpdb->query("INSERT INTO {$wpdb->prefix}files (fn) VALUES ('$fn')");
}
""",
    "sqli_neg_slashed_quoted.php": """<?php
function xx_ok_handler() {
    global $wpdb;
    $term = $_POST['term'];
    $wpdb->get_results("SELECT * FROM {$wpdb->prefix}log WHERE label = '$term'");
}
""",
    "sqli_neg_prepared.php": """<?php
function xx_prepared_handler($request) {
    global $wpdb;
    $name = $request->get_param('name');
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE name = %s", $name));
}
""",
    # ---------------------------------------------------------------- xss
    "public/xss_pos_stored.php": """<?php
function xx_render_banner() {
    echo '<div class="banner">' . get_option('xx_banner_html') . '</div>';
}
add_action('wp_footer', 'xx_render_banner');

function xx_save_banner() {
    update_option('xx_banner_html', $_POST['html']);
    wp_send_json_success();
}
add_action('wp_ajax_nopriv_xx_save_banner', 'xx_save_banner');
""",
    "admin/xss_neg_adminonly.php": """<?php
function xx_admin_notice_render() {
    echo '<div class="notice">' . get_option('xx_admin_note') . '</div>';
}
add_action('admin_notices', 'xx_admin_notice_render');
""",
    "public/xss_neg_escaped.php": """<?php
function xx_render_safe() {
    echo '<div>' . esc_html(get_option('xx_safe_note')) . '</div>';
}
add_action('wp_footer', 'xx_render_safe');
""",
    # ---------------------------------------------------------------- upload
    "upload_pos_blacklist.php": """<?php
function xx_upload_handler() {
    $name = $_FILES['file']['name'];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (in_array($ext, array('php', 'php5', 'exe'))) {
        wp_die('not allowed');
    }
    move_uploaded_file($_FILES['file']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . $name);
}
add_action('wp_ajax_nopriv_xx_upload', 'xx_upload_handler');
""",
    "upload_neg_whitelist.php": """<?php
function xx_safe_upload_handler() {
    $name = $_FILES['file']['name'];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (!in_array($ext, array('jpg', 'jpeg', 'png', 'gif'))) {
        wp_die('not allowed');
    }
    if (!getimagesize($_FILES['file']['tmp_name'])) {
        wp_die('not an image');
    }
    move_uploaded_file($_FILES['file']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . $name);
}
""",
    # ---------------------------------------------------------------- poi
    "poi_pos_writer.php": """<?php
function xx_save_pref() {
    update_option('xx_user_pref', $_POST['pref']);
}
add_action('wp_ajax_nopriv_xx_save_pref', 'xx_save_pref');
""",
    "poi_pos_writer_sanitized.php": """<?php
function xx_save_label() {
    update_post_meta(1, 'xx_label', sanitize_text_field($_POST['label']));
}
""",
    "poi_neg_writer_array.php": """<?php
function xx_save_settings() {
    update_option('xx_settings', array('a' => sanitize_text_field($_POST['a'])));
}
""",
    # A gadget has to exist in the tree or the poi axis correctly refuses to star WRITER rows.
    # Without this file the poi positives below still PRINT but stop being candidates, and the
    # assertions - which only looked for the word "WRITER" - would not have noticed.
    "poi_gadget.php": """<?php
class XX_Gadget {
    public $cmd;
    public function __destruct() { @unlink($this->cmd); }
}
""",
    "poi_neg_writer_int.php": """<?php
function xx_save_count() {
    update_option('xx_count', intval($_POST['count']));
}
""",
    # ---------------------------------------------------------------- ssrf
    "ssrf_pos_read.php": """<?php
function xxs_proxy() {
    $url = $_GET['target'];
    $r = wp_remote_get( $url );
    wp_send_json_success( wp_remote_retrieve_body( $r ) );
}
add_action('wp_ajax_nopriv_xxs_proxy', 'xxs_proxy');
""",
    "ssrf_pos_curl.php": """<?php
function xxs_curl_fetch() {
    $ch = curl_init();
    curl_setopt( $ch, CURLOPT_URL, $_POST['endpoint'] );
    $out = curl_exec( $ch );
    echo $out;
}
add_action('wp_ajax_nopriv_xxs_curl', 'xxs_curl_fetch');
""",
    # NEGATIVE: core validated the destination. wp_safe_remote_get sets reject_unsafe_urls,
    # which runs wp_http_validate_url() -> private/loopback blocked, ports limited (H-1).
    "ssrf_neg_safe.php": """<?php
function xxs_safe_fetch() {
    $url = $_GET['target'];
    $r = wp_safe_remote_get( $url );
    wp_send_json_success( wp_remote_retrieve_body( $r ) );
}
add_action('wp_ajax_nopriv_xxs_safe', 'xxs_safe_fetch');
""",
    # NEGATIVE: the wp-google-map-plugin shape. Destination is a fixed literal; only the BODY
    # carries request data. That is CWE-862 with an outbound side effect, not CWE-918 - and
    # calling it SSRF costs two venues, because Patchstack and Wordfence both exclude SSRF.
    "ssrf_neg_body_only.php": """<?php
function xxs_check_updates() {
    $api = 'https://vendor.example.com/api/check';
    $r = wp_remote_post( $api, array( 'body' => array( 'plugin' => $_POST['productslug'] ) ) );
    echo wp_remote_retrieve_body( $r );
}
add_action('wp_ajax_xxs_check', 'xxs_check_updates');
""",
    # NEGATIVE: destination built from home_url() is the plugin's own site, not the attacker's.
    "ssrf_neg_home_url.php": """<?php
function xxs_self_ping() {
    $r = wp_remote_get( home_url( '/wp-json/xxs/v1/ping?k=' . $_GET['k'] ) );
    echo wp_remote_retrieve_body( $r );
}
add_action('wp_ajax_nopriv_xxs_ping', 'xxs_self_ping');
""",
    # NEGATIVE: ordinary registration. The id handed to wp_set_auth_cookie() was MINTED by
    # wp_create_user() on the line above, so the caller did not choose the identity - they are
    # logged in as the account they just made. sensei-lms (9,000 installs, nonce-gated) tripped
    # both the CRITICAL and the HIGH branch of this axis on exactly this shape.
    "authbypass_neg_registration.php": """<?php
function xxa_process_registration() {
    if ( ! wp_verify_nonce( $_POST['_wpnonce'], 'xxa-register' ) ) { return; }
    $user_id = wp_create_user( sanitize_user($_POST['u']), $_POST['p'], $_POST['e'] );
    if ( ! $user_id || is_wp_error( $user_id ) ) { return; }
    $current_user = get_user_by( 'id', $user_id );
    wp_set_auth_cookie( $user_id, true );
}
add_action('init', 'xxa_process_registration');
""",
    # ---------------------------------------------------------------- rce
    "rce_pos_eval.php": """<?php
function xx_render_snippet() {
    $code = wp_unslash($_POST['snippet']);
    eval($code);
}
add_action('wp_ajax_nopriv_xx_snippet', 'xx_render_snippet');
""",
    "rce_pos_callable.php": """<?php
function xx_dispatch() {
    $fn = $_POST['handler'];
    return call_user_func($fn, $_POST['arg']);
}
add_action('wp_ajax_xx_dispatch', 'xx_dispatch');
""",
    "rce_pos_varfunc.php": """<?php
function xx_run_it() {
    $cb = $_REQUEST['cb'];
    $cb();
}
""",
    "rce_pos_shell.php": """<?php
function xx_convert() {
    $file = $_POST['file'];
    exec('convert ' . $file . ' out.png');
}
""",
    "rce_neg_literal.php": """<?php
function xx_literal_dispatch() {
    return call_user_func('xx_safe_handler', 1);
}
""",
    "rce_neg_allowlist.php": """<?php
function xx_allowlisted_dispatch() {
    $fn = $_POST['handler'];
    $allowed = array('xx_alpha', 'xx_beta');
    if (!in_array($fn, $allowed)) { wp_die('no'); }
    return call_user_func($fn);
}
""",
    "rce_neg_capped.php": """<?php
function xx_admin_eval() {
    if (!current_user_can('manage_options')) { wp_die(-1, 403); }
    eval(wp_unslash($_POST['snippet']));
}
""",
    "rce_neg_datavar.php": """<?php
function xx_delete_entries($request) {
    $ids = $request->get_param('ids');
    $ids = array_map('absint', array_filter($ids, 'is_numeric'));
    return $ids;
}
""",
    "rce_neg_shortcode_atts.php": """<?php
function xx_shortcode($atts) {
    extract(shortcode_atts(array('size' => 'large'), $atts));
    return '<div>' . esc_html($size) . '</div>';
}
""",
    # ---------------------------------------------------------------- authbypass
    "ab_pos_uid.php": """<?php
function xx_sso_login() {
    $uid = intval($_GET['user_id']);
    wp_set_auth_cookie($uid);
    wp_redirect(home_url());
}
add_action('wp_ajax_nopriv_xx_sso', 'xx_sso_login');
""",
    "ab_pos_looseotp.php": """<?php
function xx_check_otp() {
    $given = $_POST['otp'];
    $stored_token = get_user_meta(get_current_user_id(), 'xx_otp', true);
    if ($stored_token == $given) {
        wp_set_auth_cookie(get_current_user_id());
    }
}
""",
    "ab_neg_verified.php": """<?php
function xx_real_login() {
    $user = get_user_by('login', $_POST['log']);
    if ($user && wp_check_password($_POST['pwd'], $user->user_pass, $user->ID)) {
        wp_set_auth_cookie($user->ID);
    }
}
""",
    "ab_neg_hashequals.php": """<?php
function xx_token_login() {
    $stored_token = get_option('xx_token');
    if (hash_equals($stored_token, (string) $_POST['token'])) {
        wp_set_auth_cookie(1);
    }
}
""",
    # The three shapes that made this axis fire on correct code: the variable is NAMED like a
    # secret but the comparison is a presence/status check.
    "ab_neg_inert_rhs.php": """<?php
function xx_status_checks($resp) {
    $useracces_token = get_option('xx_tok');
    if ($useracces_token != "") { return true; }
    $maxTokens = null;
    if ($maxTokens !== null) { return true; }
    $code = wp_remote_retrieve_response_code($resp);
    if ($code !== 200 && $code !== 201) { return false; }
    return true;
}
""",
    # fluid-checkout's shape: a plain WooCommerce login form. wp_signon() validates the password,
    # so it is the correct API, not a bypass - the first cut of the axis flagged it.
    "ab_neg_signon.php": """<?php
function xx_process_login() {
    $creds = array('user_login' => $_POST['username'], 'user_password' => $_POST['password']);
    $user = wp_signon($creds, is_ssl());
    if (is_wp_error($user)) { return false; }
    return true;
}
""",
    "ab_neg_self.php": """<?php
function xx_refresh_own_session() {
    wp_set_auth_cookie(get_current_user_id());
}
""",
    # ---------------------------------------------------------------- nonce x write
    "nonce_pos_noguard.php": """<?php
function xx_reset_everything() {
    update_option('xx_admin_email', $_POST['email']);
}
add_action('wp_ajax_xx_reset', 'xx_reset_everything');
""",
    "nonce_neg_capped.php": """<?php
function xx_capped_handler() {
    if (!current_user_can('manage_options')) { wp_die(-1, 403); }
    update_option('xx_thing', sanitize_text_field($_POST['thing']));
}
add_action('wp_ajax_xx_capped', 'xx_capped_handler');
""",
    "nonce_neg_wrapped.php": """<?php
class XX_Guarded {
    public function check_nonce() { return $this->check_permissions(); }
    public function check_permissions() {
        if (!current_user_can('manage_options')) { wp_die(-1, 403); }
        return true;
    }
    public function do_write() {
        $this->check_nonce();
        wp_insert_post(array('post_title' => 'x'));
    }
}
add_action('wp_ajax_xx_wrapped', 'do_write');
""",
    "nonce_neg_core_alias.php": """<?php
add_action('wp_ajax_xx_download', 'wp_ajax_install_plugin');
""",
}


def build(tmp):
    for rel, src in FIXTURES.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")


def run_axis(name, tmp):
    st = vdp.scan(tmp)
    buf = io.StringIO()
    with redirect_stdout(buf):
        vdp.AXES[name](tmp, st)
    return buf.getvalue()


CASES = [
    # (axis, must_contain, must_not_contain, why)
    ("authbypass", [], ["authbypass_neg_registration.php"],
     "NEGATIVE: registration mints the id with wp_create_user() before logging in - the caller "
     "never picked the identity (sensei-lms' shape; it tripped BOTH branches before the fix)"),
    ("ssrf", ["ssrf_pos_read.php", "BODY-RETURNED", "<<<"], [],
     "unvalidated wp_remote_get on a request URL whose body is returned = read-SSRF (H-7b)"),
    ("ssrf", ["ssrf_pos_curl.php", "raw cURL"], [],
     "raw cURL has no validation at all and pre_http_request cannot intercept it"),
    ("ssrf", [], ["ssrf_neg_safe.php"],
     "NEGATIVE: wp_safe_remote_get() ran wp_http_validate_url() - not an internal-network SSRF"),
    ("ssrf", [], ["ssrf_neg_body_only.php"],
     "NEGATIVE: fixed destination, only the BODY is request-derived - CWE-862, not CWE-918"),
    ("ssrf", [], ["ssrf_neg_home_url.php"],
     "NEGATIVE: destination is home_url() - the plugin's own site, not attacker-chosen"),
    ("sqli", ["sqli_pos_rest.php", "REST-PARAM"], [],
     "REST params are unslashed by core (class-wp-rest-server.php:372) - case (4)"),
    ("sqli", ["sqli_pos_unslash.php", "UNSLASHED-REQUEST"], [],
     "wp_unslash() puts the quote back - case (2)"),
    ("sqli", ["sqli_pos_files.php", "FILES"], [],
     "$_FILES is never touched by wp_magic_quotes - case (4)"),
    ("sqli", [], ["sqli_neg_slashed_quoted.php"],
     "NEGATIVE: slashed $_POST inside quotes is the 265-manual-FP class"),
    ("sqli", [], ["sqli_neg_prepared.php"],
     "NEGATIVE: $wpdb->prepare()"),
    ("xss", ["xss_pos_stored.php", "SITE-WIDE", "xx_save_banner"], [],
     "unescaped stored value on wp_footer, and the writer is found and reported"),
    # The tool deliberately still PRINTS the admin-only row -- "looked at it, it does not qualify"
    # is a coverage statement worth keeping.  What must not happen is it being classified as
    # site-wide or starred, so the assertion is on the verdict, not on the filename's absence.
    ("xss", ["xss_neg_adminonly.php:", "admin-only"], [],
     "NEGATIVE: admin-only render is labelled admin-only, not SITE-WIDE"),
    ("xss@line:xss_neg_adminonly.php", [], ["SITE-WIDE", "<<<"],
     "NEGATIVE: the admin-only row carries no site-wide flag and no star"),
    ("xss", [], ["xss_neg_escaped.php"],
     "NEGATIVE: esc_html()"),
    ("upload", ["upload_pos_blacklist.php", "BLACKLIST-UPLOAD", "phar"], [],
     "blacklist that forgets phar/pht/phtml/htaccess"),
    ("upload", [], ["upload_neg_whitelist.php"],
     "NEGATIVE: positive whitelist + getimagesize (user-submitted-posts' shape)"),
    ("poi@line:poi_pos_writer.php", ["WRITER", "<<<"], ["NO-GADGET"],
     "raw request string into update_option -> get_option() maybe_unserialize()s it, and the tree "
     "has a gadget so it becomes a candidate"),
    ("poi@line:poi_pos_writer_sanitized.php", ["WRITER"], [],
     "sanitize_text_field does NOT stop O:8:\"Foo\":0:{} - must still flag"),
    ("poi", [], ["poi_neg_writer_array.php"],
     "NEGATIVE: writer always stores an array (gutena-forms' shape)"),
    ("poi", [], ["poi_neg_writer_int.php"],
     "NEGATIVE: intval()"),
    ("rce", ["rce_pos_eval.php", "eval / dynamic code"], [],
     "eval() of an unauthenticated request value"),
    ("rce", ["rce_pos_callable.php", "callable injection"], [],
     "call_user_func with a request-derived callable and no allowlist"),
    ("rce", ["rce_pos_varfunc.php", "variable function call"], [],
     "$cb() where $cb comes from $_REQUEST"),
    ("rce", ["rce_pos_shell.php", "shell command"], [],
     "exec() with a request value concatenated in"),
    ("rce@line:rce_neg_literal.php", [], ["<<<"],
     "NEGATIVE: call_user_func with a LITERAL callable - the shape that dominates normal code"),
    ("rce@line:rce_neg_allowlist.php", [], ["<<<"],
     "NEGATIVE: in_array() allowlist stands between the request and the callable"),
    ("rce@line:rce_neg_capped.php", [], ["<<<"],
     "NEGATIVE: current_user_can() on the handler"),
    ("rce@line:rce_neg_datavar.php", [], ["<<<"],
     "NEGATIVE: array_map('absint', $ids) - the CALLABLE is literal, only the DATA is request-derived "
     "(gutena-forms' shape; the first cut of this axis starred it)"),
    ("rce", [], ["rce_neg_shortcode_atts.php"],
     "NEGATIVE: extract(shortcode_atts(...)) - the array is the plugin's own, not the request"),
    ("authbypass", ["ab_pos_uid.php", "login as request-chosen user"], [],
     "wp_set_auth_cookie() with a user id straight from the query string"),
    ("authbypass", ["ab_pos_looseotp.php", "not hash_equals"], [],
     "OTP compared with == : timing oracle plus PHP type juggling"),
    ("authbypass@line:ab_neg_verified.php", [], ["<<<"],
     "NEGATIVE: wp_check_password() ran first - this is just a login form"),
    ("authbypass@line:ab_neg_hashequals.php", [], ["<<<"],
     "NEGATIVE: hash_equals() is the correct comparison"),
    ("authbypass", [], ["ab_neg_inert_rhs.php"],
     "NEGATIVE: secret-NAMED variable compared to \"\"/null/200 - presence and status checks, not "
     "authentication (all three shapes came from real plugins the first cut flagged)"),
    ("authbypass", [], ["ab_neg_signon.php"],
     "NEGATIVE: wp_signon() IS the password check, not a way around one (fluid-checkout's shape)"),
    ("authbypass", [], ["ab_neg_self.php"],
     "NEGATIVE: the uid is get_current_user_id(), not a request value"),
    ("nonce", ["xx_reset_everything", "NO-GUARD"], [],
     "handler with no nonce and no capability, reachable via wp_ajax_"),
    ("nonce", [], ["xx_capped_handler"],
     "NEGATIVE: current_user_can() in the handler"),
    ("nonce", [], ["do_write"],
     "NEGATIVE: two-hop custom guard wrapper (the ns-cloner shape that broke the round-5 script)"),
    ("nonce", [], ["wp_ajax_install_plugin"],
     "NEGATIVE: callback body is not in the plugin (G-4 HANDLER-NOT-FOUND)"),
]


def check_no_gadget() -> int:
    """A WRITER with no gadget in the plugin must be printed but NOT starred.

    Second-order object injection needs something to fire the smuggled object; with no
    __destruct/__wakeup and no vendor tree there is no PoC to write from this plugin alone. Uses
    its own tree because the main fixture set deliberately contains a gadget.
    """
    tmp = Path(tempfile.mkdtemp(prefix="vdpaxes_nogadget_"))
    (tmp / "w.php").write_text(FIXTURES["poi_pos_writer.php"], encoding="utf-8")
    text = run_axis("poi", tmp)
    ok = "WRITER" in text and "NO-GADGET-IN-PLUGIN" in text and "<<<" not in text
    print("%s  [poi] NEGATIVE: WRITER with no gadget in the plugin is printed, not starred"
          % ("PASS" if ok else "FAIL"))
    if not ok:
        print("        output was:\n%s" % text)
    return 0 if ok else 1


def main():
    tmp = Path(tempfile.mkdtemp(prefix="vdpaxes_"))
    build(tmp)
    out = {a: run_axis(a, tmp) for a in vdp.AXES}
    fails = 0
    for axis, must, must_not, why in CASES:
        if "@line:" in axis:
            # scope the assertion to the single output line mentioning a given file
            axis, needle = axis.split("@line:")
            text = "\n".join(l for l in out[axis].splitlines() if needle in l)
        else:
            text = out[axis]
        missing = [m for m in must if m not in text]
        present = [m for m in must_not if m in text]
        ok = not missing and not present
        print("%s  [%s] %s" % ("PASS" if ok else "FAIL", axis, why))
        if missing:
            print("        missing from output: %s" % missing)
        if present:
            print("        should NOT appear:   %s" % present)
        fails += 0 if ok else 1
    if fails:
        print("\n--- raw output ---")
        for a, t in out.items():
            print("### %s\n%s" % (a, t))
    fails += check_no_gadget()   # needs its own tree, so it runs outside the CASES loop
    print("\n%d/%d cases pass" % (len(CASES) + 1 - fails, len(CASES) + 1))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
