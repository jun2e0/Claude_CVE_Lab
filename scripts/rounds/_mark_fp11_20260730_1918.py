"""Round 2 (2026-07-30 19:18) — manual FP batch 2: the remaining fifteen targets.

Nothing survived. Each reason names the guard or the fact that closes it.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

R = {}

R["import-users-from-csv-with-meta"] = (
    "Read for privilege escalation, since importing users with a CSV-supplied role is exactly that "
    "shape. It closes on three separate guards: the import entry point requires "
    "current_user_can( apply_filters( 'acui_capability', 'create_users' ) ) "
    "(classes/import.php:41); assigning a role during import additionally requires "
    "current_user_can( 'promote_users' ) (classes/import.php:706); and uploads are restricted to "
    "the 'csv' extension allow-list before move_uploaded_file (classes/import.php:933).\n"
    "The wp_ajax_acui_fire_cron and wp_ajax_acui_fire_cron_no_session handlers "
    "(classes/cron.php:11-12) do have NO capability check - only "
    "check_ajax_referer('codection-security','security') - and the second one even calls "
    "wp_set_current_user( 0 ) before running the import. That was traced to the nonce's minting "
    "sites: every one of them (classes/columns.php:41/51/108, classes/cron.php:621/639/690) renders "
    "inside ACUI_Columns::admin_gui() / the cron settings tab on tools_page_acui, which is behind "
    "the plugin's own capability. columns.php:108 is inside a commented-out block. So a "
    "lower-privileged user cannot obtain the token. Recorded as hardening debt, not a "
    "vulnerability: the capability check is genuinely absent and the nonce is the only lock."
)

R["media-library-assistant"] = (
    "The unauthenticated streaming/transfer pair was cleared in the previous batch (per-site "
    "AES-256-CBC token + post_name/post_date match + the attachment's own file). Everything else "
    "in this plugin's candidate list is either (a) inside examples/plugins/, which are sample "
    "add-ons shipped as documentation and not loaded by the plugin, or (b) on the admin screens "
    "under tools_page_mla / the Settings tabs, whose handlers verify "
    "MLACore::MLA_ADMIN_NONCE_ACTION and the plugin capability. The header_injection hits in "
    "class-mla-file-downloader.php emit Content-Disposition for a filename derived from the "
    "resolved attachment, not from the request."
)

R["tutor"] = "See the previous batch - all 137 AJAX registrations were enumerated and swept."

R["woocommerce-ajax-filters"] = (
    "The plugin-install path (includes/wizard.php:604) is inside the setup wizard, which verifies "
    "wp_verify_nonce( $nonce, 'br-aapf-setup' ) and then requires BOTH "
    "current_user_can('install_plugins') AND current_user_can('activate_plugins') "
    "(includes/wizard.php:587-591); the plugin list it installs from is a hard-coded map, so the "
    "call_user_func on 'update_option_func' is over plugin-authored callbacks. The AJAX "
    "registrations sit behind current_user_can('manage_berocket_aapf') (:40). The XSS hits are "
    "admin-screen markup built from the plugin's own option arrays, and the 'ssrf' in "
    "berocket/includes/updater.php targets the vendor's fixed update endpoint."
)

R["woolentor-addons"] = (
    "The plugin activation path checks current_user_can('activate_plugins') twice - once in the "
    "REST permission_callback (includes/admin-panel/includes/classes/Api/Plugins.php:77) and again "
    "inside the method (:252) - and the install path requires current_user_can('install_plugins') "
    "(:194). The currency-switcher / wishlist / popup-builder nopriv handlers are frontend "
    "shopper features (switch currency, add to wishlist, fetch a popup) whose writes land on the "
    "caller's own session or user meta. The XSS hits render Elementor widget settings, which are "
    "authored by a user who can already edit the page."
)

R["secure-custom-fields"] = (
    "The three 'rce' hits are call_user_func( $block['render_callback'], ... ) in "
    "includes/blocks.php - the callback comes from the BLOCK REGISTRATION array that a developer "
    "supplied via acf_register_block_type(), not from the request; ACF is calling the block's own "
    "renderer. The XSS hits echo block markup and field-group admin UI built from the same "
    "registration data. This is the WordPress.org-maintained ACF fork; the render pipeline is the "
    "product."
)

R["patchstack"] = (
    "Both 'sqli' hits (includes/listener.php:720 and :735) are $wpdb->prepare() with %d/%s "
    "placeholders, and the value that reaches the second query is additionally filtered through "
    "filter_var( $ip, FILTER_VALIDATE_IP ) before use. The option writes are the plugin's own "
    "firewall settings on its admin screen, and the two 'xss' hits render the plugin's block page."
)

R["wp-letsencrypt-ssl"] = (
    "The 'auth_bypass' hit is WPLE_Plesk::wple_plesk_login_handler, which opens with "
    "! wp_verify_nonce( $_POST['wplepleskapi'], 'wple_pleskapi' ) || "
    "! current_user_can('manage_options') -> exit (classes/le-pleskapi.php:84) - it stores Plesk "
    "API credentials the administrator typed in, it does not authenticate anyone. The AJAX "
    "handlers in admin/le_ajax.php verify their own nonces ('verifyhttprecords' etc.), minted on "
    "the plugin's SSL-setup admin screen. The GoDaddy DNS 'ssrf' posts to that vendor's fixed API "
    "host with the administrator's own key."
)

R["cloudsecure-wp-security"] = (
    "modules/waf-engine.php reads file_get_contents('php://input') and runs xml_parse() over it - "
    "that is the WAF INSPECTING the incoming request body, which is the plugin's whole job, not a "
    "file read. No filesystem path is involved. The parser is xml_parser_create() (expat), which "
    "is non-validating and does not resolve external entities, so it is not an XXE either."
)

R["jetformbuilder"] = (
    "includes/classes/tools.php:506 is the generic helper Tools::call( $callback, ...$params ), "
    "guarded by is_callable() and invoked by plugin code with its own callbacks - no request value "
    "reaches the callable name. The plugin's prior path-traversal record is against <= 3.5.6.2; "
    "this release is 3.6.4.2."
)

R["filebird"] = (
    "includes/Classes/Tree.php:149 runs $wpdb->get_results( $query ) where both branches that "
    "build $query are entirely static SQL over {$wpdb->prefix} tables; the single variable, "
    "apply_filters('fbv_folder_created_by','0'), is bound through $wpdb->prepare() with %d. The "
    "'fbv_all_folders_and_count' filter is a third-party extension point. The Convert option write "
    "and the yaymail banner are admin-screen code."
)

R["bookly-responsive-appointment-booking-tool"] = (
    "lib/utils/Common.php:87 is the generic Common::redirect( $url ) helper - it emits "
    "header('Location: ...') for a URL its CALLER supplies, and the callers pass admin_url()/ "
    "plugin page URLs. No request parameter reaches it at this line. The two option writes are the "
    "plugin's own installer/updater state."
)

R["wp-table-builder"] = (
    "inc/Admin/Api/ - the REST controllers for the table builder's admin UI. The export header and "
    "settings write are behind the controllers' permission callbacks, and the exported content is "
    "the table definition the administrator authored."
)

R["sticky-menu-or-anything-on-scroll"] = (
    "wp_ajax_sticky_dismiss_notice is an admin-notice dismissal, which Wordfence lists as a common "
    "false positive and Patchstack rejects explicitly. The four 'xss' hits render the plugin's own "
    "settings fields on its options page."
)

R["admin-site-enhancements"] = (
    "classes/class-admin-menu-organizer.php:527 writes the admin menu order the administrator "
    "arranged, on the plugin's own settings screen."
)

R["angie"] = (
    "The theme install/activate REST routes each carry a permission_callback: "
    "current_user_can('install_themes') for the installer "
    "(modules/theme-manager/components/theme-installer.php:54), current_user_can('switch_themes') "
    "for the activator (:67) and current_user_can('delete_themes') for the deleter. Checked "
    "closely because 'Plugin / Theme Installation or Activation' is a Wordfence in-scope class. "
    "The settings option write is on the plugin's own settings screen."
)

R["responsive-menu"] = "No candidates; entry-point sweep found no unauthenticated handler."

ok = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t in R:
        r = kb.mark_manual_fp(t, e.get("file"), e.get("line"), R[t])
        if r != "not_found":
            ok += 1
print(f"marked {ok} manual FP(s)")
