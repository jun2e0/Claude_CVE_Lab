"""One-shot round closer for the 2026-07-31 23:00 round (band 5,000-50,000).

Marks every manually reviewed candidate as a false positive WITH A REASON, then
records the three defects that were dynamically confirmed in the local lab.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb
from rt.verifier import VerifiedFinding

# ------------------------------------------------------------------ manual FPs
GUARDED_SETTINGS_ICS = (
    "Admin settings saver. Every update_option() in _admin_page_callback_save_* is "
    "inside `if (r34ics_admin_full_access(false) && wp_verify_nonce($_POST['r34ics-*-nonce'], 'r34ics'))` "
    "and the option NAMES are literals. Not reachable below administrator."
)
GUARDED_SETTINGS_CL = (
    "clean-login CleanLogin_Settings::maybe_update_options() is only ever called from render(), "
    "which wp_die()s unless current_user_can('manage_options'), and it verifies the "
    "'codection-security' nonce before any write. Option names are literals."
)
REST_API_DEAD = (
    "rest-api 2.0-beta15 ships the 2016 WP-API controllers, but every file is required behind "
    "`if (!class_exists('WP_REST_*_Controller'))` and create_initial_rest_routes() behind "
    "`if (!function_exists(...))`. Core has defined all of them since WP 4.7, so the plugin's copies "
    "are never loaded. Measured in the lab with the plugin ACTIVE (WP 7.0.1): reflection resolves "
    "WP_REST_Posts_Controller to /var/www/html/wp-includes/rest-api/endpoints/..., "
    "create_initial_rest_routes to wp-includes/rest-api.php, and "
    "method_exists('WP_REST_Controller','get_post') is NO. Dead code on any WP >= 4.7."
)

MANUAL_FPS = [
    # ---- wpzoom-elementor-addons
    ("wpzoom-elementor-addons", "includes/wpzoom-elementor-ajax-posts-grid.php", 62,
     "nopriv AJAX guarded only by the public 'wpz_posts_grid_load_more' nonce (G-2), so treat it as "
     "unauthenticated - but the handler has no VDP-class impact: $args starts with a hardcoded "
     "post_status=>'publish' and only category_name / category__not_in / orderby / order / offset are "
     "merged from the request, so no private/draft disclosure and WP_Query whitelists orderby (no SQLi). "
     "The template include is safe: $data['grid_style'] is cast with (int) before use, so "
     "'templates/.../layout-'.$grid_style.'.php' cannot traverse. All rendered fields go through "
     "esc_html/esc_attr and Elementor\\Utils::validate_html_tag(), so no XSS."),
    # ---- material-design-icons-for-elementor
    ("material-design-icons-for-elementor", "includes/settings.php", 128,
     "save_settings() checks wp_verify_nonce($_REQUEST['_nonce'],'md-icons') AND "
     "current_user_can('manage_options') before update_option(); the option name is the fixed "
     "$this->key. Only wp_ajax_ (no nopriv) registration."),
    # ---- gutena-forms
    ("gutena-forms", "includes/admin/class-admin.php", 113,
     "gutena_forms_dismiss_notice is an authenticated AJAX handler that only flips a notice-dismissal "
     "flag. No sensitive object, no privilege change - fails the VDP 'significant/sensitive object' bar."),
    ("gutena-forms", "includes/handlers/class-form-submit-handler.php", 401,
     "SSRF destination is the literal 'https://www.google.com/recaptcha/api/siteverify'; only the "
     "POST body carries request data. Hardcoded host = not SSRF (protocol G / H-1)."),
    ("gutena-forms", "includes/handlers/class-form-submit-handler.php", 482,
     "SSRF destination is the literal 'https://challenges.cloudflare.com/turnstile/v0/siteverify'. "
     "Hardcoded host = not SSRF."),
    ("gutena-forms", "includes/admin/class-admin.php", 263,
     "Second-order POI dead at the WRITER (H-7c): the only path into entry_data/metadata is "
     "Gutena_Forms_Admin_Helper::sanitize_serialize_data(), and both call sites "
     "(class-manage-store.php:161,184 and :99) pass an ARRAY ($form_submit_data['raw_data'] / the form "
     "schema). is_serialized() is false for arrays, so maybe_serialize() always wraps the whole array; "
     "an attacker string that looks serialized is stored nested as s:N:\"O:...\" and round-trips back as "
     "a plain string. No object instantiation possible."),
    ("gutena-forms", "includes/admin/class-forms-entries-table.php", 116,
     "Same writer as class-admin.php:263 - maybe_unserialize() only ever sees a serialized ARRAY that "
     "the plugin itself produced. No attacker-controlled serialized payload reaches it."),
    ("gutena-forms", "includes/admin/class-forms-entries-table.php", 102,
     "ORDER BY is whitelisted: $table_data['orderby'] falls back to 'entry_id' unless "
     "in_array($_GET['orderby'], array('entry_id','added_time')), and $order is a DESC/ASC ternary. "
     "Everything else in the query is $wpdb->prepare()d. Admin list-table screen only."),
    # ---- clean-login
    ("clean-login", "include/settings.php", 279,
     "Value is printed as esc_attr($gcaptcha_sitekey) inside a value=\"\" attribute. Escaped."),
    ("clean-login", "include/settings.php", 283,
     "Value is printed as esc_attr($gcaptcha_secretkey) inside a value=\"\" attribute. Escaped."),
    ("clean-login", "include/controller.php", 340,
     "Not an auth bypass: this wp_signon() is the opt-in 'automatic login' step that runs only after "
     "wp_create_user() succeeded in the SAME request, and it signs in with the $username/$pass1 that "
     "request just created - the caller cannot name another account. The whole register branch is "
     "behind wp_verify_nonce($_POST['clean_login_wpnonce'],'clean_login_wpnonce')."),
]
for ln in list(range(156, 187)):
    MANUAL_FPS.append(("clean-login", "include/settings.php", ln, GUARDED_SETTINGS_CL))
for ln in (2508, 2511, 2514, 2542, 2572, 2588, 2605, 2622, 2625):
    MANUAL_FPS.append(("ics-calendar", "class-r34ics.php", ln, GUARDED_SETTINGS_ICS))
for f, ln in (("lib/endpoints/class-wp-rest-attachments-controller.php", 580),
              ("lib/endpoints/class-wp-rest-attachments-controller.php", 145)):
    MANUAL_FPS.append(("rest-api", f, ln, REST_API_DEAD))

moved = notfound = 0
for target, f, line, reason in MANUAL_FPS:
    # a file:line can hold more than one finding (e.g. open_redirect + header_injection)
    while True:
        r = kb.mark_manual_fp(target, f, line, reason)
        if r != "moved":
            break
        moved += 1
    if r == "not_found" and moved == 0:
        notfound += 1
print(f"manual FPs moved: {moved}")

# ------------------------------------------------------- dynamically confirmed
CONFIRMED = [
    VerifiedFinding(
        plugin="ics-calendar", version="12.1.3",
        file="functions.php", line=2206,
        vuln_class="broken_access_control",
        sink="update_option('r34ics_feed_urls')",
        code="$r34ics_feed_urls = array_filter(array_merge((array)get_option('r34ics_feed_urls'), array($uniqid => $url))); update_option('r34ics_feed_urls', $r34ics_feed_urls, false);",
        engines=["manual", "dynamic"], agreement=True, guards=[],
        verdict="confirmed", confidence="high",
        rationale=(
            "Unauthenticated persistent option write. wp_ajax_nopriv_r34ics_ajax (r34ics-ajax.php:96) has NO "
            "nonce (removed in 11.5.8 'due to caching plugin conflicts') and no capability check. $_POST['args'] "
            "is a hex key into the stored option r34ics_ajax_args_<sha1>, and that key is printed in the public "
            "page HTML as data-args on every [ics_calendar] container, so any anonymous visitor can read it. "
            "$_POST['js_args'] is then array_merge()d OVER the stored args, so js_args[url] overrides the feed "
            "URL. The 'url' key takes the first branch of the sanitiser loop and therefore never passes through "
            "wp_kses_post. r34ics_url_uniqid_array_convert() -> r34ics_url_uniqid() -> r34ics_url_uniqid_update() "
            "appends any string starting with 'http' to the r34ics_feed_urls option, unbounded and with no "
            "fetch/validation first."),
        severity_hint="low",
        diff=(
            "--- a/r34ics-ajax.php\n+++ b/r34ics-ajax.php\n@@\n"
            "+// FIX: never let the request register new feed URLs. Resolve uniqid -> URL only;\n"
            "+// treat any http(s) value in js_args['url'] as invalid instead of calling\n"
            "+// r34ics_url_uniqid_update(). Registration belongs to the shortcode render path.\n"),
    ),
    VerifiedFinding(
        plugin="wpzoom-elementor-addons", version="1.4.9",
        file="includes/wpzoom-template-manager.php", line=64,
        vuln_class="broken_access_control",
        sink="wp_ajax_get_wpzoom_* (10 handlers)",
        code="add_action('wp_ajax_get_wpzoom_templates_library_view', array($this,'get_wpzoom_templates_library_view'));",
        engines=["manual", "dynamic"], agreement=True, guards=[],
        verdict="confirmed", confidence="high",
        rationale=(
            "Ten wp_ajax_ handlers registered in WPZOOM_Elementor_Library_Manager::__construct() have neither "
            "current_user_can() nor check_ajax_referer(): get_wpzoom_templates_library_view, "
            "get_wpzoom_pages_library_view, get_wpzoom_preview, get_filter_options, "
            "get_wpzoom_sections_library_view, get_wpzoom_section_preview, get_sections_filter_options, "
            "get_wpzoom_wireframes_library_view, get_wpzoom_wireframe_preview, get_wireframes_filter_options. "
            "Any authenticated user down to Subscriber can invoke them. ajax_get_wpzoom_preview() also passes "
            "raw $_POST['data'] into get_preview_template() with no type check."),
        severity_hint="low",
        diff=("--- a/includes/wpzoom-template-manager.php\n+++ b/includes/wpzoom-template-manager.php\n@@\n"
              "+// FIX: each handler must start with\n"
              "+//   check_ajax_referer('wpzoom_template_library');\n"
              "+//   if (!current_user_can('edit_posts')) wp_send_json_error(null, 403);\n"),
    ),
    VerifiedFinding(
        plugin="meks-flexible-shortcodes", version="1.3.8",
        file="meks-shortcodes.php", line=99,
        vuln_class="broken_access_control",
        sink="wp_ajax_mks_generate_shortcodes_ui",
        code="add_action( 'wp_ajax_mks_generate_shortcodes_ui', 'mks_generate_shortcodes_ui' );",
        engines=["manual", "dynamic"], agreement=True, guards=[],
        verdict="confirmed", confidence="high",
        rationale=(
            "mks_generate_shortcodes_ui() has no current_user_can() and no nonce check, so any authenticated "
            "user down to Subscriber receives the full admin shortcode-builder UI from admin-ajax.php."),
        severity_hint="low",
        diff=("--- a/meks-shortcodes.php\n+++ b/meks-shortcodes.php\n@@\n"
              "+// FIX: gate the handler\n"
              "+//   check_ajax_referer('mks_shortcodes_ui');\n"
              "+//   if (!current_user_can('edit_posts')) wp_die(-1, 403);\n"),
    ),
]

DYN = {
    "ics-calendar": {
        "verdict": "confirmed",
        "method": "unauthenticated HTTP probe + option dump (engine3) + escalation pass",
        "evidence": (
            "Lab WP 7.0.1, ics-calendar 12.1.3 the only active plugin. Published a page containing "
            "[ics_calendar url=\"https://example.com/rt-baseline.ics\" view=\"month\"]; an anonymous GET of that "
            "page returned data-args=\"2524373e269dbeb6b972cbd375e2312d2e5473d4\". Five anonymous POSTs (NO "
            "cookies) to /wp-admin/admin-ajax.php with "
            "action=r34ics_ajax&subaction=display_calendar&args=<that key>&js_args[url]=<target> all returned "
            "HTTP 200. Afterwards `wp option get r34ics_feed_urls` contained all five attacker-supplied strings "
            "(http://example.com/rt-attacker.ics, http://169.254.169.254/latest/meta-data/, "
            "http://127.0.0.1/rt-loopback, http://10.0.0.1/rt-private, http://localhost:8080/wp-config.php), "
            "each under a fresh r34ics-url-* key. Baseline: the option held only the legitimate feed before."),
        "escalation_attempted": (
            "Tried to turn the option write into unauthenticated SSRF and it does NOT work - measured, not "
            "reasoned (I-2d). A pre_http_request interceptor mu-plugin logged every outbound request during the "
            "five probes and recorded ONLY the unrelated wp-cron POST; not one attacker URL was fetched. Root "
            "cause: r34ics_url_uniqid_array_convert() is a TOGGLE - an item starting with 'http' is converted TO "
            "a uniqid, and only a non-http item is looked UP as a uniqid. So overriding js_args[url] with a real "
            "URL yields a uniqid, and _url_get_contents() then receives that uniqid, where "
            "wp_http_validate_url() rejects it for having no host. Chaining the two steps needs the uniqid, "
            "which is uniqid('r34ics-url-', true) = ~1e6 microtime x ~1e8 lcg_value() and is never echoed "
            "(templates emit only the integer feed_key). Also checked the read-back path for stored XSS: "
            "r34ics_feed_urls is surfaced in the admin system report via "
            "r34ics_array_diagnostic_output_callback(), but that echoes wp_kses_post($value), which strips "
            "script/handlers - no XSS. DoS by growing the option is volume-dependent and therefore excluded by "
            "the DoS criteria. Severity stays low; no CVSS uplift."),
    },
    "wpzoom-elementor-addons": {
        "verdict": "confirmed",
        "method": "authenticated subscriber probe (engine3) + escalation pass",
        "evidence": (
            "Lab WP 7.0.1 with elementor + wpzoom-elementor-addons 1.4.9 active. Created subscriber "
            "rt_sub_probe (uid 92) and minted its auth cookies with wp_generate_auth_cookie(). With those "
            "cookies: get_wpzoom_sections_library_view -> HTTP 200, 166,578 bytes; "
            "get_wireframes_filter_options -> HTTP 200; get_wpzoom_preview -> HTTP 200, 1,184 bytes of preview "
            "markup. Negative control: the same get_wpzoom_preview call with NO cookies -> HTTP 400 body '0' "
            "(wp_ajax_ only), which proves the 200s came from the subscriber session and not from an open "
            "endpoint."),
        "escalation_attempted": (
            "Could not raise it. (1) XSS: get_preview_template() prints esc_url($thumb_url.'-full.png') and "
            "esc_attr($data['name']) - both escaped; measured with data[thumbnail]=https://rt-attacker.example"
            ".net/track and the value landed inside src=\"\" concatenated after the S3 prefix, still escaped. "
            "(2) SSRF: the thumbnail only reaches an <img src> rendered in the CALLER's browser, never a "
            "server-side fetch. (3) Sensitive-object reach: guard_sweep --sensitive reports 0 credential/hash/"
            "backup reachable entry points, and the handlers only read the bundled JSON catalogs plus "
            "wp_remote_get() of the hardcoded https://api.wpzoom.com/elementor/templates/. Impact stays "
            "'subscriber reads the template catalogue'."),
    },
    "meks-flexible-shortcodes": {
        "verdict": "confirmed",
        "method": "authenticated subscriber probe (engine3) + escalation pass",
        "evidence": (
            "Lab WP 7.0.1 with meks-flexible-shortcodes 1.3.8 active. Subscriber rt_sub_probe (uid 92) called "
            "GET /wp-admin/admin-ajax.php?action=mks_generate_shortcodes_ui with no nonce -> HTTP 200 and "
            "200,445 bytes of the admin shortcode-builder markup (<div id=\"mks_wrap\" class=\"wrap\"> ... tab "
            "list)."),
        "escalation_attempted": (
            "Could not raise it. The included template path is 'templates/'.$section['id'].'.php' where "
            "$sections is a hardcoded literal array - the only way to influence it is the "
            "'mks_shortcodes_ui_args' filter, which needs server-side code, so there is no LFI. The handler "
            "writes nothing (no update_option / no user or post write) and reads no credential, so it is "
            "information disclosure of admin UI markup only. Stays low."),
    },
}

ids = {}
for vf in CONFIRMED:
    kb.record(vf, {"round": "20260731_2300", "band": "5000-50000"})
    fid = vf.fingerprint()
    ids[vf.plugin] = fid
    r = kb.apply_dynamic(fid, DYN[vf.plugin])
    print(f"confirmed {vf.plugin}: id={fid} apply_dynamic={r}")

print("done")
