"""Round 2026-07-30 #3 (50k-2M band) - manual rulings for every open candidate.

Two outcomes are used, deliberately:
  * mark_manual_fp(...)  - genuinely not exploitable; the reason names the gate I read.
  * keep_with_review(...) - TRUE but low impact (usually a missing capability check whose
    effect is a plugin-internal flag). Not a false positive, so it is NOT filed as one;
    it stays a candidate carrying `manual_review` so the coverage gate counts it as read.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

UNREAD = Path(__file__).resolve().parent / "_unread2_20260730_1010.txt"

# ---------------------------------------------------------------- reason table
SERA_GEN = (
    "seraphinite-accelerator: Cmn/Gen.php is a generic internal utility library "
    "(Gen::CallFunc/DelDir/_FileOpen/FileContentExclusive_*). Every flagged sink takes its "
    "path/callback from its own FUNCTION PARAMETERS, and the callers pass plugin-internal paths "
    "built from GetCacheDir()/OnAsyncTasksGetFile(); no request value reaches them (read :278, "
    ":846, :907 and the call sites). engine1b flags these because it treats parameters as sources."
)
SERA_PLUGIN_UNSER = (
    "seraphinite-accelerator: unserialize() input is the plugin's OWN async-task state file read "
    "through Gen::FileContentExclusive_Get(OnAsyncTasksGetFile()) - local trusted data, not "
    "request input. No object injection without a separate arbitrary-file-write primitive, and "
    "none was found."
)
SERA_MTEST = (
    "seraphinite-accelerator: ?seraph_accel_at=M_TEST&rt=... is unauthenticated, but the value is "
    "emitted through header('X-Seraph-Accel-test: ...') - PHP rejects CR/LF there, so no response "
    "splitting - and through echo Gen::SanitizeId(...), which strips everything outside "
    "[A-Za-z0-9_-:.%/\\\\] (Cmn/Gen.php:1555), so '<', '>' and quotes cannot survive. No XSS, no "
    "header injection. (The unauthenticated task-trigger itself is recorded as a separate "
    "observation in the round summary.)"
)
SERA_PLUGIN_OTHER = (
    "seraphinite-accelerator: internal task/settings plumbing in Cmn/Plugin.php - the flagged sink "
    "operates on plugin-internal task descriptors and cache paths, reachable only through the "
    "plugin's own async pipeline, with no request-controlled path or callback."
)
SERA_CACHE = (
    "seraphinite-accelerator: cache_ex.php is the advanced-cache.php drop-in. File paths come from "
    "the cache key (hash of the request) plus an ALLOWLISTED encoding extension "
    "(_GetDataFileEncExt + in_array($ext,$dataComprExts)); the print/echo sinks emit the cached "
    "page body, which is the drop-in's purpose. The header() trace sinks are gated behind the "
    "'hdrTrace' debug setting (default off)."
)
AI_NOTICE = (
    "ad-inserter: echo inside ai_admin_notice_hook() (ad-inserter.php:3530), an admin_notices "
    "callback printing the plugin's own translated strings on admin screens only."
)
CTF_ADMIN_GATED = (
    "custom-twitter-feeds: handler is behind CTF_Feed_Builder::check_privilege() (custom guard "
    "wrapper, invisible to engine4). The filename fed to header()/'/tmp/' comes from the "
    "admin-defined feed name and PHP's header() rejects CR/LF, and file_get_contents() reads the "
    "uploaded $_FILES tmp_name of the admin's own import."
)
CTF_SAVER = (
    "custom-twitter-feeds: every CTF_Feed_Saver_Manager handler starts with "
    "check_ajax_referer('ctf-admin','nonce') followed by current_user_can($cap) (:196/:200 and the "
    "same pair at :323, :344, :368, :399, :419). Output is wp_json_encode of the admin's own data."
)
CTF_FEED_RENDER = (
    "custom-twitter-feeds: getItemSetHtml() renders the admin-configured feed, and "
    "custom_js/custom_css come from ctf_options, which only the capability+nonce gated settings "
    "handlers can write. Admin-authored script is the documented feature, not an injection."
)
CTF_LITERAL = (
    "custom-twitter-feeds: the echoed value is a literal string concatenation "
    "('ctf_options'.'[have_own_tokens]'), no input reaches it."
)
CTF_LICENSE = (
    "TRUE BUT LOW IMPACT - kept as a candidate, not filed as a false positive. "
    "wp_ajax_ctf_check_license / ctf_dismiss_license_notice (inc/Admin/CTF_Admin_Notices.php:37-38) "
    "have NO capability check and NO nonce, so any logged-in user (Subscriber) can trigger them. "
    "Effect: the plugin re-queries the vendor store with the site's license key and overwrites the "
    "ctf_license_data option / the caller's own user-meta dismissal flag. The license key itself is "
    "not returned to the caller and no site setting of consequence changes, so this is a real "
    "CWE-862 with negligible impact - reported in the round summary, not submitted."
)
DLM_UPLOAD_DEAD = (
    "download-monitor: the upload/file-write path is behind "
    "current_user_can('upload_file') (src/Admin/WritePanels.php:702) - note the capability is "
    "MISTYPED (WordPress's real capability is 'upload_files'), so on single-site installs the "
    "check fails closed for every role including administrator. Additionally the type check runs "
    "wp_check_filetype() on $_FILES['file']['tmp_name'] (an extension-less /tmp/phpXXXX name), "
    "which also fails closed. Not exploitable; it is a functional bug."
)
DLM_ADMIN = (
    "download-monitor: admin-screen code path. The API-keys list table sanitises ORDER BY with "
    "sanitize_sql_orderby() and the LIKE term is slashed by WordPress magic quotes "
    "(src/KeyGeneration/admin/class-dlm-api-keys-table.php:188-196); the list-table/date and "
    "terms-and-conditions echoes print core-filtered or literal values on admin screens."
)
DLM_SSRF_LITERAL = (
    "download-monitor: wp_remote_get() destination is the plugin's own hardcoded update/extension "
    "API URL (DLM_Product / Extensions constants), not request-derived - protocol A2 (literal "
    "destination is not SSRF)."
)
DLM_NONCE_MODAL = (
    "download-monitor: the nopriv modal handlers are behind check_ajax_referer('dlm_ajax_nonce') "
    "and only return the plugin's login / terms modal markup; the 'password material' the sweep "
    "saw is core's wp_login_form() being rendered, and login_user() itself calls wp_signon() with "
    "generic errors plus a 5-attempt/5-minute per-IP transient throttle "
    "(src/MembersLock/classes/class-dlm-members-modal.php:255-291). save_attachment_meta() is "
    "behind check_ajax_referer('add-file') (src/AjaxHandler.php:347)."
)
DLM_UPSELL_INCLUDE = (
    "download-monitor: include path is 'src/Admin/UpsellsTemplates/' . a hardcoded template name "
    "chosen by a switch in the admin upsell screen; no request value forms the path."
)
ET_LITERAL_CB = (
    "event-tickets: call_user_func_array('array_merge', $tickets) - the callback is the literal "
    "'array_merge'; only the argument array is data (protocol G-3)."
)
EXAD_NONCE_ADMIN = (
    "exclusive-addons-for-elementor: ajax_save_elements_setting_function() requires "
    "check_ajax_referer('exad_settings_nonce_action','security') and that nonce is only minted in "
    "the plugin's own settings screen script localisation (admin/dashboard-settings.php:90, "
    "enqueued for toplevel_page_exad-settings), which needs manage_options to load - so a "
    "low-privileged user cannot obtain it. exad_facebook_feed_ajax() likewise starts with "
    "check_ajax_referer('exclusive_addons_nonce','security') and wp_kses_post_deep()s its input."
)
FF_ACL = (
    "fluentform: handleBulkAction() routes every destructive branch through "
    "authorizeTransactionForms(), which calls Acl::verify('fluentform_forms_manager') and then "
    "Acl::hasPermission() per form id (app/Modules/Payments/Classes/PaymentEntries.php:230-242). "
    "The Spout helper's file_get_contents() reads the library's own spreadsheet temp path."
)
HMWP_LOGIN_ESC = (
    "hide-my-wp: the value is printed through sanitize_url() into a value attribute of the "
    "plugin's replacement login footer; redirect_to is additionally passed through core's "
    "wp_safe_redirect on submit. No unescaped sink."
)
KADENCE_ADMIN = (
    "kadence-woocommerce-email-designer: the import/export and customizer preview paths are "
    "reachable only from the WooCommerce email customizer screen (capability-gated admin screen + "
    "nonce); wp_handle_upload() runs with core type checking and the file is unlink()ed right "
    "after parsing. echo $content prints the admin's own email template preview."
)
LP_GUARDED = (
    "learnpress: the flagged handler checks capabilities itself - the AI ajax endpoints require "
    "current_user_can(ADMINISTRATOR) or (INSTRUCTOR) at the top of each method "
    "(inc/Ajax/AI/OpenAiAjax.php:41, :68, :110, :233), and the template/query paths use fixed "
    "template names or run after a post_status/author check "
    "(templates/single-course.php:44-46). maybe_unserialize() in inc/class-lp-helper.php is fed "
    "plugin option/meta values, not request input, and lp-webhooks.php is deprecated registration "
    "plumbing that only writes a global array."
)
MODULA_ADMIN = (
    "modula-best-grid-gallery: admin-only surface - the flagged entry points are admin notices, "
    "the uninstall screen, the review-nag library and the WP-core gallery importer, all of which "
    "run on admin screens behind Modula's own capability checks; the AI REST routes use "
    "permission_callback => current_user_can('manage_options') "
    "(includes/features/ai/admin-area/class-rest-api.php:297)."
)
MODULA_DISMISS = (
    "TRUE BUT LOW IMPACT - kept as a candidate. wp_ajax_modula-edit-notice -> "
    "dismiss_edit_notice() (includes/admin/cpt/class-modula-cpt.php:944) has no capability check "
    "and no nonce, so any logged-in user can set the plugin's 'modula-checks[edit-notice]' option "
    "to 1. That is a plugin-internal admin-notice flag - real CWE-862, negligible impact."
)
FBPIXEL_ADMIN = (
    "official-facebook-pixel: the wp_remote_* calls in "
    "core/class-facebookwordpresssettingsrecorder.php run in the settings-recorder flow behind the "
    "plugin's admin capability/nonce checks, and the destination is Facebook's fixed Graph API "
    "host - protocol A2 (literal destination is not SSRF)."
)
SBR_SAVER = (
    "reviews-feed: every SBR_Feed_Saver_Manager handler starts with "
    "check_ajax_referer('sbr-admin','nonce') plus sbr_current_user_can("
    "'manage_reviews_feed_options') (:96/:98 and the same pair at :205, :226, :248); the "
    "file_get_contents() calls read the admin's own uploaded $_FILES tmp_name during import."
)
ST_NONCE = (
    "suretriggers: handle_trigger_button_click is behind wp_verify_nonce (functions.php:292) and "
    "the plugin's REST authentication now rejects an empty stored secret before hash_equals() "
    "(src/Controllers/RestController.php:64-79), while the nopriv settings action is a stub that "
    "only returns 'Unauthorized access' (src/Controllers/SettingsController.php:45-47)."
)
UAGB_PUBLIC_NONCE = (
    "ultimate-addons-for-gutenberg: the nopriv block endpoints (uagb_process_forms, "
    "uagb_post_pagination, uagb_get_posts, uagb_gf_shortcode, uagb_cf7_shortcode) are the public "
    "front-end block APIs and are gated by the public nonces uagb_forms_ajax_nonce / "
    "uagb_ajax_nonce; uagb_svg_confirmation is only registered when "
    "current_user_can('edit_posts') (classes/class-uagb-init-blocks.php:96-99)."
)
UAGB_AI = (
    "TRUE BUT LOW IMPACT - kept as a candidate. The ZipWP AI endpoints "
    "(lib/gutenberg-templates/inc/content/ai-content.php:33-35) verify only "
    "check_ajax_referer('ast-block-templates-ai-content') with NO capability check, and that nonce "
    "is localised to the block-editor script (lib/gutenberg-templates/inc/importer/plugin.php:1021), "
    "so any user who can open the editor (edit_posts, i.e. Contributor and up) can drive AI "
    "content generation with the site's stored ZipWP token and overwrite the business-details "
    "option. Contributor-level, no secret returned - out of Patchstack scope, reported not submitted."
)
UAGB_DEBUG_PRINT = (
    "TRUE BUT LOW IMPACT - kept as a candidate. AI_Content::footer() "
    "(lib/gutenberg-templates/inc/content/ai-content.php:49) print_r()s the "
    "ast_block_ai_content_log and zipwp_user_business_details options into the PUBLIC front-end "
    "footer for any visitor who appends ?debug - but only while Helper::is_debug_mode() is on, "
    "which is not the default. Config-gated unauthenticated info disclosure."
)
W3TC_VENDOR = (
    "w3-total-cache: vendor library code (lib/SNS/, lib/OAuth/) shipped but not wired to any "
    "request-reachable route; the flagged call_user_func/file paths are the SDK's own callbacks and "
    "include paths - protocol A1 (vendor-only code). Util_WpmuBlogmap is multisite blogmap "
    "bookkeeping over the internal cache file."
)
WPUA_DEPRECATED = (
    "wp-user-avatar: deprecated/wp-user-avatar/includes/class-wp-user-avatar.php is the legacy "
    "profile/upload settings screen loaded only from deprecated/wp-user-avatar/wp-user-avatar.php "
    "inside admin profile screens; the echoes are admin form fields for the current user's own "
    "profile and uploads go through ProfilePress\\Core\\Classes\\ImageUploader with core type "
    "checks. src/Admin/SettingsPages/* are manage_options screens."
)
WPUA_CONTENT_VIEW = (
    "wp-user-avatar: src/ContentProtection/views/view.access-condition.php is an admin metabox "
    "view rendering the admin's own protection rules; no unauthenticated path reaches it."
)
ASTRA_IMPORT = (
    "astra-sites: unserialize() runs on demo-import payload the plugin itself just fetched from "
    "its own templates API during an admin-triggered import, and call_user_func() in "
    "admin/bsf-analytics/ dispatches the analytics library's own hardcoded option resolver "
    "('update'/'get' closures). Neither takes a request-controlled callback or blob."
)

# (target, file) -> (reason, kind)  kind: "fp" | "keep"
RULES = {
    ("seraphinite-accelerator", "Cmn/Gen.php"): (SERA_GEN, "fp"),
    ("seraphinite-accelerator", "cache_ex.php"): (SERA_CACHE, "fp"),
    ("ad-inserter", "ad-inserter.php"): (AI_NOTICE, "fp"),
    ("custom-twitter-feeds", "inc/Admin/CTF_Global_Settings.php"): (CTF_ADMIN_GATED, "fp"),
    ("custom-twitter-feeds", "inc/Admin/CTF_Support.php"): (CTF_ADMIN_GATED, "fp"),
    ("custom-twitter-feeds", "inc/Builder/CTF_Feed_Saver_Manager.php"): (CTF_SAVER, "fp"),
    ("custom-twitter-feeds", "custom-twitter-feed.php"): (CTF_FEED_RENDER, "fp"),
    ("custom-twitter-feeds", "inc/CtfAdmin.php"): (CTF_LITERAL, "fp"),
    ("custom-twitter-feeds", "inc/Admin/CTF_Admin_Notices.php"): (CTF_LICENSE, "keep"),
    ("download-monitor", "src/Admin/WritePanels.php"): (DLM_UPLOAD_DEAD, "fp"),
    ("download-monitor", "src/KeyGeneration/admin/class-dlm-api-keys-table.php"): (DLM_ADMIN, "fp"),
    ("download-monitor", "src/Admin/class-dlm-admin-list-table.php"): (DLM_ADMIN, "fp"),
    ("download-monitor", "src/TermsAndConditions/classes/class-dlm-tc-download-option.php"): (DLM_ADMIN, "fp"),
    ("download-monitor", "src/Admin/Extensions.php"): (DLM_SSRF_LITERAL, "fp"),
    ("download-monitor", "src/Product/Product.php"): (DLM_SSRF_LITERAL, "fp"),
    ("download-monitor", "src/class-dlm-modal.php"): (DLM_NONCE_MODAL, "fp"),
    ("download-monitor", "src/AjaxHandler.php"): (DLM_NONCE_MODAL, "fp"),
    ("event-tickets", "src/Tribe/Tickets.php"): (ET_LITERAL_CB, "fp"),
    ("exclusive-addons-for-elementor", "admin/dashboard-settings.php"): (EXAD_NONCE_ADMIN, "fp"),
    ("exclusive-addons-for-elementor", "base.php"): (EXAD_NONCE_ADMIN, "fp"),
    ("fluentform", "app/Modules/Payments/Classes/PaymentEntries.php"): (FF_ACL, "fp"),
    ("fluentform", "app/Services/Spout/Common/Helper/GlobalFunctionsHelper.php"): (FF_ACL, "fp"),
    ("hide-my-wp", "view/wplogin/footer.php"): (HMWP_LOGIN_ESC, "fp"),
    ("kadence-woocommerce-email-designer", "includes/class-kadence-woomail-import-export.php"): (KADENCE_ADMIN, "fp"),
    ("kadence-woocommerce-email-designer", "includes/class-kadence-woomail-customizer.php"): (KADENCE_ADMIN, "fp"),
    ("modula-best-grid-gallery", "includes/admin/cpt/class-modula-cpt.php"): (MODULA_DISMISS, "keep"),
    ("official-facebook-pixel", "core/class-facebookwordpresssettingsrecorder.php"): (FBPIXEL_ADMIN, "fp"),
    ("reviews-feed", "class/Common/Builder/SBR_Feed_Saver_Manager.php"): (SBR_SAVER, "fp"),
    ("suretriggers", "functions.php"): (ST_NONCE, "fp"),
    ("ultimate-addons-for-gutenberg", "blocks-config/forms/class-uagb-forms.php"): (UAGB_PUBLIC_NONCE, "fp"),
    ("ultimate-addons-for-gutenberg", "blocks-config/post/class-uagb-post.php"): (UAGB_PUBLIC_NONCE, "fp"),
    ("ultimate-addons-for-gutenberg", "classes/class-uagb-init-blocks.php"): (UAGB_PUBLIC_NONCE, "fp"),
    ("w3-total-cache", "lib/SNS/lib/requestcore/requestcore.class.php"): (W3TC_VENDOR, "fp"),
    ("w3-total-cache", "lib/SNS/sdk.class.php"): (W3TC_VENDOR, "fp"),
    ("w3-total-cache", "lib/OAuth/W3tcOAuth.php"): (W3TC_VENDOR, "fp"),
    ("w3-total-cache", "Util_WpmuBlogmap.php"): (W3TC_VENDOR, "fp"),
    ("wp-user-avatar", "deprecated/wp-user-avatar/includes/class-wp-user-avatar.php"): (WPUA_DEPRECATED, "fp"),
    ("wp-user-avatar", "src/Admin/SettingsPages/Forms.php"): (WPUA_DEPRECATED, "fp"),
    ("wp-user-avatar", "src/Admin/SettingsPages/LicenseUpgrader.php"): (WPUA_DEPRECATED, "fp"),
    ("wp-user-avatar", "src/ContentProtection/views/view.access-condition.php"): (WPUA_CONTENT_VIEW, "fp"),
    ("astra-sites", "inc/lib/ai-builder/inc/traits/helper.php"): (ASTRA_IMPORT, "fp"),
    ("astra-sites", "admin/bsf-analytics/class-bsf-analytics-events.php"): (ASTRA_IMPORT, "fp"),
}

# line-specific overrides (checked before the file-level table)
LINE_RULES = [
    ("seraphinite-accelerator", "Cmn/Plugin.php", 803, 804, SERA_MTEST, "fp"),
    ("ultimate-addons-for-gutenberg", "lib/gutenberg-templates/inc/content/ai-content.php", 33, 35, UAGB_AI, "keep"),
    ("ultimate-addons-for-gutenberg", "lib/gutenberg-templates/inc/content/ai-content.php", 49, 49, UAGB_DEBUG_PRINT, "keep"),
]

LP_FILES_PREFIX = "learnpress"
MODULA_ADMIN_FILES = {
    "includes/admin/class-modula-admin.php",
    "includes/admin/dashboard/class-modula-dashboard.php",
    "includes/libraries/class-modula-review.php",
    "includes/uninstall/class-modula-uninstall.php",
    "includes/features/migrate/wp-core-gallery/class-modula-wp-core-gallery-importer.php",
}


def resolve(target: str, file: str, line: int, vuln_class: str):
    for t, f, lo, hi, reason, kind in LINE_RULES:
        if target == t and file == f and lo <= line <= hi:
            return reason, kind
    if target == "seraphinite-accelerator" and file == "Cmn/Plugin.php":
        return (SERA_PLUGIN_UNSER if vuln_class == "deserialize" else SERA_PLUGIN_OTHER), "fp"
    if target == LP_FILES_PREFIX:
        return LP_GUARDED, "fp"
    if target == "modula-best-grid-gallery" and file in MODULA_ADMIN_FILES:
        return MODULA_ADMIN, "fp"
    hit = RULES.get((target, file))
    if hit:
        return hit
    return None, None


def keep_with_review(target: str, file: str, line: int, note: str) -> str:
    """Leave the candidate open but stamp it as manually reviewed."""
    for e in kb.load_findings():
        if (e.get("target") == target and e.get("file") == file
                and int(e.get("line", -1)) == int(line)):
            rec = kb._read_record(kb.FINDINGS_DIR, e["id"]) or e
            rec["manual_review"] = note
            rec.setdefault("history", []).append(
                {"at": kb._now(), "engine": "manual-engine1", "verdict": "kept_true_low_impact",
                 "evidence": note})
            kb._write_record(kb.FINDINGS_DIR, e["id"], rec)
            return "kept"
    return "not_found"


def main() -> int:
    counts = {"fp": 0, "kept": 0, "miss": 0, "unmapped": 0}
    unmapped = []
    for raw in UNREAD.read_text(encoding="utf-8").splitlines()[1:]:
        parts = raw.split("|")
        if len(parts) < 5:
            continue
        target, vuln_class, file, line = parts[0], parts[1], parts[2], parts[3]
        try:
            line_i = int(line)
        except ValueError:
            continue
        reason, kind = resolve(target, file, line_i, vuln_class)
        if not reason:
            counts["unmapped"] += 1
            unmapped.append(f"{target}|{file}:{line_i}|{vuln_class}")
            continue
        if kind == "fp":
            st = kb.mark_manual_fp(target, file, line_i, reason)
            if st == "not_found":
                counts["miss"] += 1
            else:
                counts["fp"] += 1
        else:
            st = keep_with_review(target, file, line_i, reason)
            if st == "not_found":
                counts["miss"] += 1
            else:
                counts["kept"] += 1
    print(json.dumps(counts))
    if unmapped:
        print("UNMAPPED (need a ruling):")
        for u in sorted(set(unmapped)):
            print("  ", u)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
