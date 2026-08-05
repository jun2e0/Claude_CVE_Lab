"""Round 2026-07-31 22:00 manual FP batch (band 50k-1M, seed 731011, 20 targets).

No new finding. Also clears a long-standing needs_review (real-cookie-banner SSRF) that had
been carried by the KB from an earlier round without a conclusion.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

RCB = (
    "real-cookie-banner 5.2.28. Clears the SSRF candidate at inc/rest/Scanner.php:233 that an "
    "earlier round left as needs_review with no conclusion.\n"
    "The route IS a read-SSRF shape — routeScanWithoutLogin does wp_remote_get($url) and returns "
    "the full response as ['body' => base64_encode(...)] plus status and headers, i.e. the fetched "
    "content comes back to the caller (§H-7b's qualifier). Two things close it. (a) There is an "
    "explicit same-host check: wp_parse_url($url)['host'] must equal the host of $job->data->url, "
    "and the job is looked up by jobId. (b) More decisively, the whole Scanner controller is "
    "administrator-only — every route uses permission_callback() = "
    "current_user_can(Core::MANAGE_MIN_CAPABILITY), and MANAGE_MIN_CAPABILITY is "
    "'manage_real_cookie_banner' (inc/Core.php:89), a custom cap that Activator.php:77 grants only "
    "to roles already holding ADD_MANAGE_MIN_CAPABILITY_TO_ALL_USERS_WITH = 'manage_options' "
    "(Core.php:85). An administrator making the server fetch a URL is not a privilege crossing.\n"
    "The other candidates: routeDelete (Consent.php:311) deletes a consent row via "
    "$wpdb->delete(..., ['id' => %d]) and its route registration at :70 uses the same admin "
    "permission_callback — the five '__return_true' routes in that file are the visitor-facing "
    "consent endpoints (/consent GET+POST, /consent/clear, /consent/dynamic-predecision) which "
    "must accept anonymous callers to record a visitor's own consent. Templates.php and Config.php "
    "candidates are behind permission_callback / permission_callback_customize."
)

WPMDB = (
    "wp-migrate-db 2.7.10. Everything is administrator-only through two shared guards.\n"
    "REST: all 15 routes go through WPMDBRestAPIServer::registerRestRoute(), which sets "
    "permission_callback to WPMDBRestAPIServer::permission_callback() = current_user_can('export') "
    "on single site / 'manage_network_options' on multisite. 'export' is an administrator-only "
    "core capability.\n"
    "AJAX: the four wp_ajax_wpmdb_* handlers each open with $this->http->check_ajax_referer(...), "
    "and that wrapper (class/Common/Http/Http.php:123) verifies the nonce AND re-checks the same "
    "'export' capability, ending the request on either failure.\n"
    "LATENT HARDENING DEBT worth recording even though it is currently inert: registerRestRoute "
    "guards on the MISSPELLED key — if ( ! isset( $args['permissions_callback'] ) ) — while "
    "assigning the correctly spelled $args['permission_callback']. Today no route in the plugin "
    "passes either key, so the default always applies and everything is admin-gated. But a future "
    "route that passes 'permissions_callback' would suppress the default AND leave "
    "'permission_callback' unset, and register_rest_route() with no permission_callback is "
    "effectively public. A one-character typo away from an unauthenticated DB-migration API."
)

TINYMCE = (
    "tinymce-advanced 5.9.2. The options_write and 'LFI' candidates are the settings save and the "
    "settings import.\n"
    "save_settings() (tinymce-advanced.php:966, sink at :1031) has no inline guard, but its only "
    "request-reachable caller is import_from_file() -> import_export_settings_file(), which is "
    "hooked to admin_init and opens with if ( ! current_user_can('manage_options') ) return; "
    "(:1103) followed by wp_verify_nonce('tadv-import-settings'). The settings screen itself is "
    "add_options_page(..., 'manage_options', ...) at :1160.\n"
    "The file_get_contents() at :1086 is NOT an LFI: the argument is "
    "$_FILES['tadv-import']['tmp_name'], i.e. the PHP-managed upload temp path, and it is preceded "
    "by wp_check_filetype(..., ['json' => 'application/json']) with an early return unless the "
    "extension is json. No request-controlled path reaches it."
)

TAWKTO = (
    "tawkto-live-chat. Both 'LFI' hits are file_get_contents('php://input') — reading the request "
    "body of a JSON API call, not a filesystem path. A literal stream wrapper, so nothing is "
    "attacker-steerable. Both call sites are preceded by "
    "$this->validate_request_auth(self::TAWK_ACTION_*, $post_data), which ends the request with "
    "'Invalid request' on failure."
)

ULTIMATE_BLOCKS = (
    "ultimate-blocks 3.5.8. The plugin_install candidate is the version-rollback handler "
    "(includes/Ultimate_Blocks_Version_Control.php:47), which runs WP_Upgrader->install() on a "
    "wordpress.org download URL built from $_POST['version']. It opens with "
    "current_user_can('manage_options') && check_ajax_referer(VERSION_ROLLBACK_AJAX_ACTION, "
    "'nonce', false) — both required, administrator only. The download URL is pinned to the "
    "plugin's own wordpress.org package via plugins_api, so the version string selects a release "
    "rather than an arbitrary host.\n"
    "The one [OPEN] entry point, admin_post_fs_clone_resolution, is Freemius SDK vendor code; "
    "_handle_clone_resolution() returns immediately unless the request's handler_id matches the "
    "instance's own request_handler_id, which is generated server-side."
)

IMAGIFY = (
    "imagify 2.3.1. The options_write candidate (inc/classes/class-imagify-settings.php:409) is "
    "the Settings API sanitize callback, reached through WordPress's own options.php flow, which "
    "enforces the registered capability and the settings-group nonce before any callback runs. "
    "guard_sweep reports 12/12 entry points guarded and no unauthenticated surface."
)

CMB2 = (
    "cmb2 2.10.1. Nothing submitted, but this one is worth writing down because it is the round's "
    "only genuinely interesting shape and the reason it is not a finding is a PRECONDITION, not a "
    "guard.\n"
    "CMB2_Ajax::oembed_handler() is registered on BOTH wp_ajax_ and wp_ajax_nopriv_ "
    "(includes/CMB2_Ajax.php:51-52) and its only gate is wp_verify_nonce($_REQUEST"
    "['cmb2_ajax_nonce'], 'ajax_nonce'). That nonce is minted in CMB2_JS::localize() "
    "(includes/CMB2_JS.php:200) and CMB2_JS::enqueue() explicitly handles the !is_admin() branch, "
    "so on a site that renders CMB2 fields on the front end the token is printed for anonymous "
    "visitors — consistent with the nopriv registration existing at all. Inside the handler "
    "object_id, object_type and field_id are taken from $_REQUEST with NO sanitisation and passed "
    "to get_oembed(), and two things follow from that:\n"
    "  (a) get_oembed() concatenates $args['field_id'] into a rel=\"...\" attribute unescaped "
    "(CMB2_Ajax.php:182). The response is wp_send_json_success(), so it only renders where CMB2's "
    "own JS injects it — the caller's page. Self-inflicted, not cross-user.\n"
    "  (b) With object_type='options-page' the oembed cache is hijacked "
    "(hijack_oembed_cache_set -> cache_action) into "
    "cmb2_options($this->object_id)->update($meta_key, $value, true), i.e. the WordPress OPTION "
    "NAMED BY THE REQUEST. $meta_key is constrained to the '_oembed_' prefix and the value is "
    "provider-returned embed HTML, so it is arbitrary-option-name creation rather than "
    "arbitrary-value control — the same bounded shape as the wp-google-map-plugin finding.\n"
    "WHY IT IS NOT REPORTED AGAINST CMB2: cmb2_ajax() — and therefore the whole registration — is "
    "called only from CMB2_Hookup_Field::init() case 'oembed' (CMB2_Hookup_Field.php:57-59). CMB2 "
    "installed on its own is a framework that registers NOTHING; reaching this needs a consuming "
    "plugin that (1) defines an oembed field and (2) exposes CMB2 markup where the attacker can "
    "read the nonce. Demonstrating that would mean writing the consumer myself, which is the "
    "planted-fixture problem this workspace has already ruled out as evidence. Recorded as a "
    "conditional weakness of the framework, to be revisited if a real consumer in the band turns "
    "up."
)

SWEEP_CLEAN = (
    "Swept, nothing to read. guard_sweep --sensitive reports no unguarded and no unauthenticated "
    "entry point. Notes on the two that did show something: woocommerce-menu-bar-cart's "
    "wp_ajax_nopriv_wpmenucart_ajax is the public cart-fragment refresh (returns the visitor's own "
    "cart markup, nonce-verified); woo-permalink-manager's "
    "wp_ajax_premmerce_url_manager_ignore_banner is an admin-notice dismissal, and its other "
    "[OPEN] hit is the same Freemius SDK clone handler noted under ultimate-blocks."
)

BY_TARGET = {
    "real-cookie-banner": RCB,
    "wp-migrate-db": WPMDB,
    "tinymce-advanced": TINYMCE,
    "tawkto-live-chat": TAWKTO,
    "ultimate-blocks": ULTIMATE_BLOCKS,
    "imagify": IMAGIFY,
    "cmb2": CMB2,
    "click-to-chat-for-whatsapp": SWEEP_CLEAN,
    "image-widget": SWEEP_CLEAN,
    "easy-table-of-contents": SWEEP_CLEAN,
    "search-regex": SWEEP_CLEAN,
    "wp-add-custom-css": SWEEP_CLEAN,
    "astra-import-export": SWEEP_CLEAN,
    "404page": SWEEP_CLEAN,
    "scheduled-post-trigger": SWEEP_CLEAN,
    "official-statcounter-plugin-for-wordpress": SWEEP_CLEAN,
    "tidio-live-chat": SWEEP_CLEAN,
    "woocommerce-menu-bar-cart": SWEEP_CLEAN,
    "woo-permalink-manager": SWEEP_CLEAN,
    "wp-add-mime-types": SWEEP_CLEAN,
}

ok = skipped = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t not in BY_TARGET:
        continue
    if e.get("status") == "Confirmed":
        skipped += 1
        continue
    if kb.mark_manual_fp(t, e.get("file"), e.get("line"), BY_TARGET[t]) != "not_found":
        ok += 1

print(f"marked {ok} manual FP(s); kept {skipped} confirmed")
