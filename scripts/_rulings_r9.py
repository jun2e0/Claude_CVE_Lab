#!/usr/bin/env python
"""Engine-1 rulings for the second 50k-100k band round (2026-07-28 23:40).

FP   = read it; it cannot be reached, or the guard the scanner missed is real.
KEPT = read it; it IS a real gap, but it is not being promoted to a submission
       (recorded as read, not as a false positive).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

BWS_REMOTE = (
    "bws_menu is BestWebSoft's shared framework. The 'deserialize'/'ssrf' hits are "
    "maybe_unserialize(wp_remote_retrieve_body($r)) on a response from a HARDCODED https:// "
    "bestwebsoft.com endpoint (license check / feature request / deactivation form). The URL is a "
    "literal, so there is no SSRF, and the object-injection would need a MITM on TLS to the vendor. "
    "Both paths also sit behind admin screens."
)
BWS_ADMIN = (
    "bws_menu framework admin surface: the handler runs on the plugin's own settings / deactivation "
    "screen, which BestWebSoft renders behind the plugin menu capability. No lower-privileged caller "
    "reaches it."
)
WPACU_ADMIN = (
    "Wp Asset CleanUp admin surface. Verified the gate pattern in this same file at Update.php:1537: "
    "`if (! Menu::userCanAccessPlugin()) { echo 'Error: Not enough privileges...'; exit(); }` runs "
    "before the remote fetch/echo. The values printed are the plugin's own generated asset paths and "
    "settings, authored by whoever already has that capability, so no privilege boundary is crossed. "
    "SettingsAdminOnlyForAdmin.php is named for its own gate."
)
KUBIO_ADMIN = (
    "kubio: after fixing guard_sweep's REST parsing this plugin resolves to 97 guarded / 0 unguarded "
    "entry points - every route carries permission_callback => current_user_can('edit_theme_options'). "
    "The LFI/XSS hits are internal template and demo-site paths built from the plugin's own constants, "
    "reached only from those gated routes."
)
TPAE = (
    "The Plus Addons: the 'SSRF' sinks are wp_remote_* to hardcoded vendor endpoints (dashboard/license "
    "and the deactivate-feedback form), not request-controlled URLs. The two nopriv handlers "
    "(tpae_form_submission, L_theplus_more_post) were read in full: both take their configuration from "
    "an AES-256-GCM blob (L_tp_plus_simple_decrypt, per-site key in the tp_key_random_generate option), "
    "so recipient/query settings cannot be forged, and load-more additionally checks "
    "get_post_type_object($post_type)->public before querying."
)
SURECART = (
    "SureCart: the header_injection hits are its own cookie helper and the REST webhook/integration "
    "controllers setting response headers from plugin-controlled values; the BAC hit is SettingService "
    "reached from routes that carry their own permission callbacks."
)
WPHEALTH = (
    "WP Umbrella: every one of these sits behind the plugin's remote-API auth. The router marks the "
    "routes PERMISSION_WITH_SECRET_TOKEN (Core/Controllers.php), and MaintenanceMode's generated "
    "drop-in verifies an Ed25519 signature (sodium_crypto_sign_verify_detached) over "
    "method+path+body-hash+timestamp+nonce. Note for the record: UploadModule::withFile() really does "
    "move_uploaded_file() to ABSPATH . sanitize_file_name($_FILES['file']['name']) with no extension "
    "restriction - that is webroot write-anything, and the ONLY thing standing in front of it is the "
    "vendor secret token. Worth re-checking if that token check is ever weakened."
)
GLT = (
    "Google Language Translator: the gtranslate.php url addon echoes/redirects using its own language "
    "code table; values reaching the sinks are matched against the plugin's language list first, and "
    "the settings page output is admin-authored."
)

FP = [
    # google-captcha / bws_menu
    ("google-captcha", "bws_menu/bws_menu.php", 149, BWS_REMOTE),
    ("google-captcha", "bws_menu/class-bws-settings.php", 1442, BWS_REMOTE),
    ("google-captcha", "bws_menu/class-bws-settings.php", 1453, BWS_REMOTE),
    ("google-captcha", "bws_menu/deactivation-form.php", 400, BWS_REMOTE),
    ("google-captcha", "bws_menu/deactivation-form.php", 411, BWS_REMOTE),
    ("google-captcha", "bws_menu/class-bws-settings.php", 1475, BWS_ADMIN),
    ("google-captcha", "bws_menu/deactivation-form.php", 433, BWS_ADMIN),
    ("google-captcha", "google-captcha.php", 1628,
     "wp_ajax_gglcptch-test-keys / _test_keys_verification: both open with "
     "wp_verify_nonce($_REQUEST['_wpnonce'], $_REQUEST['action']) and the nonce for those actions is "
     "minted only on the plugin's settings screen, which is behind the plugin menu capability. The "
     "handlers render the captcha test widget; they neither read nor write anything sensitive."),
    ("google-captcha", "includes/allowlist.php", 390,
     "Every element of $_REQUEST['id'] is passed through absint() in the loop immediately above the "
     "implode(), and the branch is entered only after check_admin_referer($this->basename, "
     "'gglcptch_nonce_name'). Nothing string-typed reaches the IN (...) clause."),

    # wp-asset-clean-up
    *[("wp-asset-clean-up", f, ln, WPACU_ADMIN) for f, ln in [
        ("classes/Admin/MainAdmin.php", 235),
        ("classes/Admin/SettingsAdminOnlyForAdmin.php", 204),
        ("classes/AssetsManager.php", 476),
        ("classes/FileSystem.php", 77),
        ("classes/MainFront.php", 296),
        ("classes/OptimiseAssets/OptimizeCommon.php", 1848),
        ("classes/OptimiseAssets/OptimizeCommon.php", 1852),
        ("classes/OptimiseAssets/OptimizeCommon.php", 1858),
        ("classes/OptimiseAssets/OptimizeCommon.php", 1862),
        ("classes/Update.php", 1526),
        ("classes/Update.php", 1542),
        ("classes/Update.php", 1546),
        ("classes/Update.php", 1549),
        ("classes/Update.php", 1550),
        ("classes/Update.php", 1586),
        ("classes/Update.php", 1626),
        ("classes/Update.php", 1629),
    ]],

    # kubio
    *[("kubio", f, ln, KUBIO_ADMIN) for f, ln in [
        ("lib/admin-pages/kubio-get-started.php", 98),
        ("lib/api/colibri.php", 150),
        ("lib/api/colibri.php", 213),
        ("lib/filters/dismissable-notice.php", 95),
        ("lib/full-site-editing/block-templates.php", 142),
        ("lib/src/DemoSites/DemoSitesRepository.php", 76),
    ]],

    # the-plus-addons
    *[("the-plus-addons-for-elementor-page-builder", f, ln, TPAE) for f, ln in [
        ("includes/admin/dashboard/class-tpae-dashboard-ajax.php", 783),
        ("includes/admin/dashboard/class-tpae-dashboard-ajax.php", 845),
        ("includes/user-experience/class-tp-deactivate-feedback.php", 314),
        ("modules/enqueue/plus-generator.php", 1206),
        ("modules/enqueue/plus-generator.php", 1218),
        ("modules/widgets-feature/class-tp-load-more.php", 57),
    ]],

    # surecart / wp-health / google-language-translator
    *[("surecart", f, ln, SURECART) for f, ln in [
        ("app/helpers/cookie-helpers.php", 65),
        ("app/src/Controllers/Rest/IncomingWebhooksController.php", 87),
        ("app/src/Controllers/Rest/IntegrationsController.php", 69),
        ("app/src/Settings/SettingService.php", 27),
    ]],
    *[("wp-health", f, ln, WPHEALTH) for f, ln in [
        ("src/Controller/BackupV4/UploadModule.php", 22),
        ("src/Services/MaintenanceMode.php", 101),
        ("src/Services/Provider/Compatibility/SecuPressEDDUpdater.php", 281),
        ("src/Services/Provider/Compatibility/SecuPressEDDUpdater.php", 288),
        ("src/Services/Provider/Compatibility/SecuPressEDDUpdater.php", 303),
    ]],
    *[("google-language-translator", f, ln, GLT) for f, ln in [
        ("google-language-translator.php", 2243),
        ("url_addon/gtranslate.php", 236),
        ("url_addon/gtranslate.php", 266),
        ("url_addon/gtranslate.php", 268),
        ("url_addon/gtranslate.php", 38),
    ]],

    # rometheme-for-elementor
    *[("rometheme-for-elementor", f, ln,
       "RTMKit: the wizard/templatekit ajax handlers open with "
       "check_ajax_referer('rtmkit_wizard_nonce', 'nonce') and the include targets are built from the "
       "plugin's own template-kit directory listing, not from request input. SetupWizardApi registers "
       "its handlers only under wp_doing_ajax() and each one nonce-checks first.")
      for f, ln in [
        ("Inc/Core/PluginApi.php", 95),
        ("Inc/Modules/Helper/EditorCanvas.php", 120),
        ("Inc/Modules/Helper/EditorCanvas.php", 240),
        ("Inc/Modules/SetupWizard/SetupWizardApi.php", 25),
        ("Inc/Modules/Templatekits/TemplatekitAPI.php", 46),
        ("Inc/Modules/Templatekits/TemplatekitAPI.php", 551),
        ("views/installed_templates.php", 17),
    ]],

    # singles
    ("cf7-conditional-fields", "admin.php", 132,
     "Plugin settings screen output; the value is the admin's own saved setting."),
    ("check-email", "include/Core/UI/Page/partials/check-email-admin-status-display.php", 75,
     "Admin status partial rendered on the plugin's own log screen."),
    ("check-email", "include/Core/UI/Page/partials/check-email-admin-status-display.php", 77,
     "Same partial as :75."),
    ("check-email", "include/helper-function.php", 819,
     "The two 'unguarded' registrations the sweep flagged (oneclick_smtp_install / _activate) resolve "
     "to HANDLER-NOT-FOUND - they are dead registrations with no callback in the tree."),
    ("flexible-shipping", "classes/table-rate/views/html-shipping-settings-info-description.php", 22,
     "WooCommerce shipping-settings admin view; the description text is plugin-authored."),
    ("popups-for-divi", "includes/admin/functions.php", 211,
     "wp_remote_* to the plugin's own hardcoded onboarding endpoint; URL is a literal."),
    ("popups-for-divi", "includes/admin/hooks.php", 21,
     "wp_ajax_pfd_hide_onboarding / pfd_start_course: logged-in notice-dismissal and newsletter opt-in "
     "for the CALLER's own user meta. No cross-user effect."),
    ("popups-for-divi", "includes/shared.php", 457,
     "Same onboarding notice pair as hooks.php:21."),
    ("redirect-redirection", "includes/irrp-export-import.php", 129,
     "Redirection import/export screen: the file handle is the uploaded $_FILES tmp_name on an "
     "admin-only settings page."),
    ("the-post-grid", "app/Helpers/Fns.php", 145,
     "Header set from the plugin's own pagination helper values, not from request input."),
    ("aruba-hispeed-cache", "src/AHSC_Warmer.php", 6,
     "wp_ajax_nopriv_ahcs_cache_warmer -> ahsc_cache_warmer_ajax_action is nonce-gated and its effect "
     "is to warm the page cache (fetch the site's own URLs). No state a caller can steer."),
    ("aruba-hispeed-cache", "src/AHSC_Warmer.php", 7,
     "Same warmer handler as :6."),
]

KEPT = [
    ("https-redirection", "admin/ehssl-admin-init.php", 122,
     "REAL - this is the registration line of the CONFIRMED finding recorded as "
     "aae6dfcec0e9e93a (subscriber-reachable ajax with no nonce and no capability; one of the sibling "
     "handlers hands the caller a nonce for the privileged ehssl_update_http_urls action). Kept here so "
     "the two records are not double-counted as separate defects - one patch fixes both."),
    ("gutenkit-blocks-addon", "includes/Routes/MediaUploadFromUrl.php", 58,
     "REAL but not promoted this round - needs one more measurement. "
     "REST gutenkit/v1/media-upload-from-url has permission_callback => current_user_can('upload_files') "
     "(Author+), and its callback passes $image['url'] straight to download_url() and then "
     "wp_handle_sideload() with a request-controlled basename($image['filename']). So an AUTHOR can "
     "make the server fetch an arbitrary URL, and because the fetched bytes land in the media library "
     "the response body is readable afterwards - i.e. read-SSRF, which is the one SSRF shape "
     "S H-7b says is in scope. What is NOT yet measured: whether wp_handle_sideload's "
     "wp_check_filetype_and_ext lets a text/plain body through under a .txt name in this WP version. "
     "Measure that before writing it up; do not submit on the code reading alone."),
]

for target, file, line, reason in FP:
    print(f"FP   {target}:{file}:{line} -> {kb.mark_manual_fp(target, file, line, reason)}")

for target, file, line, note in KEPT:
    hit = None
    for e in kb.load_findings():
        if e.get("target") == target and e.get("file") == file and int(e.get("line", -1)) == line:
            hit = e
            break
    if hit is None:
        print(f"KEPT {target}:{file}:{line} -> not_found")
        continue
    hit["manual_review"] = note
    hit.setdefault("history", []).append({
        "at": kb._now(), "engine": "manual", "verdict": "kept_real", "evidence": note,
    })
    kb._write_record(kb.FINDINGS_DIR, hit["id"], hit)
    print(f"KEPT {target}:{file}:{line} -> {hit['id']}")
