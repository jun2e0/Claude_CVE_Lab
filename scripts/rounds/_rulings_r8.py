#!/usr/bin/env python
"""Engine-1 rulings for the 50k-100k band round (2026-07-28 21:25).

Two kinds of ruling, deliberately kept apart:
  * FP      - read it, it cannot be reached / the guard the scanner missed is real
  * KEPT    - read it, it IS a real missing check, but the impact is small enough
              that it is not being promoted to a submission. Recorded as read so
              the coverage gate stops counting it as unread, WITHOUT pretending
              it is a false positive.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

WPSTG_UPLOAD = (
    "Backup/Ajax/Upload.php render(): the upload path is gated and contained. canRenderAjax() requires "
    "current_user_can(manageWPSTG) + WPSTG nonce (or the access token), ajaxPrepareUpload() runs an OTP "
    "check, the filename goes through sanitize_file_name() AND must satisfy isWpstgBackupFile()/isBackupPart() "
    "(so the extension is pinned to .wpstg/.wpstg.N), and before any write the code does "
    "realpath(dirname($fullPath)) !== realpath($backupsDirectory) -> 400. No attacker-chosen path or extension "
    "survives to file_put_contents/rename."
)
WPSTG_INTERNAL = (
    "Path is plugin-internal, not request-derived: the filename is built from the plugin's own constants / "
    "a hash, never from $_GET/$_POST. engine1b followed a parameter name, not a taint source."
)

FP = [
    # ---- wp-staging (13) -------------------------------------------------
    ("wp-staging", "Backup/Ajax/Upload.php", 188, WPSTG_UPLOAD),
    ("wp-staging", "Backup/Ajax/Upload.php", 221, WPSTG_UPLOAD),
    ("wp-staging", "Backup/Ajax/Upload.php", 226, WPSTG_UPLOAD),
    ("wp-staging", "Framework/Performance/MemoryExhaust.php", 82, WPSTG_INTERNAL),
    ("wp-staging", "Framework/Performance/MemoryExhaust.php", 83, WPSTG_INTERNAL),
    ("wp-staging", "Framework/Utils/Cache/AbstractCache.php", 83, WPSTG_INTERNAL),
    ("wp-staging", "Framework/Utils/Cache/AbstractCache.php", 84, WPSTG_INTERNAL),
    ("wp-staging", "wp-staging-error-handler.php", 53,
     "fwrite() target is the plugin's own debug log path; $message is the error text, not a path. No traversal."),
    ("wp-staging", "views/settings/main-settings.php", 69,
     "$activeTab is allowlisted at line 30: array_key_exists($_GET['tab'], $tabs) or 'general'. A value outside "
     "the tab map never reaches require_once, so the concatenation cannot traverse."),
    ("wp-staging", "views/settings/main-settings.php", 71,
     "Same allowlist as line 69 ($activeTab from array_key_exists($_GET['tab'], $tabs))."),
    ("wp-staging", "Frontend/LoginForm.php", 85,
     "The header('Location:'.$redirectUrl) at :85 runs only AFTER wp_check_password() succeeds for an "
     "administrator account on the WP STAGING login form, and $redirectUrl passes sanitizeUrl(). Someone who "
     "already supplied valid admin credentials redirecting themselves is not an open redirect."),

    # ---- onesignal (8) ---------------------------------------------------
    *[("onesignal-free-web-push-notifications", "v3/onesignal-admin/onesignal-admin.php", ln,
       "Admin settings screen registered with add_menu_page(..., 'manage_options', ...) and re-checked with "
       "current_user_can('manage_options') at onesignal-admin.php:51. The echoed values are the site's own "
       "saved OneSignal settings - no lower-privileged actor can write them, so there is no crossing of a "
       "privilege boundary (admin self-XSS).")
      for ln in (188, 252, 262, 272, 282, 292, 313)],
    ("onesignal-free-web-push-notifications", "v3/onesignal-metabox/onesignal-metabox.php", 80,
     "Post-editor metabox: rendered only on edit screens, values are the post's own OneSignal settings written "
     "by someone who can already edit that post. No privilege boundary crossed."),

    # ---- koko-analytics (7) ---------------------------------------------
    ("koko-analytics", "src/Admin/Actions.php", 75,
     "src/Admin/Actions.php:40 returns early unless current_user_can('manage_koko_analytics'); the call_user_func "
     "target is looked up in a hardcoded $map, so the action name selects from a fixed table and cannot name an "
     "arbitrary callable."),
    ("koko-analytics", "src/Admin/Data_Import.php", 38,
     "action_listener() opens with current_user_can('manage_koko_analytics') && check_admin_referer("
     "'koko_analytics_import_data'); the path used is $_FILES['import-file']['tmp_name'], PHP's own temp file."),
    ("koko-analytics", "src/Import/Plausible_Importer.php", 37,
     "Same admin gate as the other importers (capability + nonce checked before the file is opened); the handle "
     "is $_FILES[...]['tmp_name']."),
    ("koko-analytics", "src/Resources/functions/collect.php", 330,
     "setcookie() value is join('-', $things) where $things comes from the caller's OWN "
     "_koko_analytics_pages_viewed cookie, and PHP refuses CR/LF/; in cookie values - so no header can be "
     "injected, and the only cookie affected is the attacker's own."),
    ("koko-analytics", "src/Resources/functions/collect.php", 366,
     "Session filename is hash('xxh64'|'sha1', seed-UA-IP) - a hex digest. Not attacker-chosen, cannot traverse."),
    ("koko-analytics", "src/Resources/functions/collect.php", 368,
     "Reads {$sessions_dir}/{$visitor_id} where $visitor_id is a hex digest; the directory is provisioned on "
     "activation and the code deliberately refuses to create it from the public endpoint."),
    ("koko-analytics", "src/Resources/functions/collect.php", 387,
     "Appends to the same digest-named session file. No request-controlled path component."),

    # ---- yith plugin-fw (6; the metabox authz one was ruled separately) --
    ("yith-woocommerce-catalog-mode", "plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php", 300,
     "Gutenberg block registration/render inside the YITH framework: the rendered values are block attributes "
     "authored by a user who can already edit the post, on an admin/editor surface."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php", 390,
     "Same block-render path as :300."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/includes/class-yit-metabox.php", 449,
     "'RCE' here is the framework's field-callback dispatch: the callable is chosen from the metabox's own "
     "registered field types, not from the request."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/includes/class-yit-metabox.php", 460,
     "Same field-callback dispatch as :449."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/includes/class-yith-bh-onboarding.php", 37,
     "Onboarding hook for the bundled hosting integration; runs in admin context and writes only its own "
     "onboarding flags."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/templates/sysinfo/system-information-panel.php", 68,
     "System-information panel template, rendered only inside the YITH admin panel (manage_options); the "
     "include target is built from the framework's own template directory listing."),
    ("yith-woocommerce-catalog-mode", "plugin-fw/templates/sysinfo/system-information-panel.php", 101,
     "Same sysinfo template as :68."),

    # ---- templates-patterns-collection (6) -------------------------------
    ("templates-patterns-collection", "includes/Admin.php", 82,
     "wp_ajax_nopriv_skip_subscribe -> skip_subscribe(): requires wp_verify_nonce($_REQUEST['nonce'], "
     "'skip_subscribe_nonce') and the only effect is set_transient/update_option of the plugin's own "
     "'skip email subscribe' flag. No sensitive state and nothing an anonymous caller gains."),
    ("templates-patterns-collection", "includes/Admin.php", 83,
     "Same handler as :82 (the nopriv twin of wp_ajax_skip_subscribe)."),
    ("templates-patterns-collection", "includes/Admin.php", 85,
     "wp_ajax_nopriv_mark_onboarding_done -> mark_onboarding_done(): nonce-checked, sets the single option "
     "'tpc_onboarding_done' to 'yes'. Nuisance at worst."),
    ("templates-patterns-collection", "includes/Admin.php", 86,
     "Same handler as :85."),
    ("templates-patterns-collection", "includes/Admin.php", 90,
     "wp_ajax_dismiss_new_tc_notice: logged-in only, dismisses a notice flag."),
    ("templates-patterns-collection", "includes/Importers/Content_Importer.php", 110,
     "The wp_remote_get() URL comes from the starter-site import payload, and every route that reaches it is "
     "registered in Rest_Server.php with permission_callback => current_user_can('manage_options'). An "
     "administrator-only SSRF against the vendor API is not a privilege boundary crossing."),

    # ---- mainwp-child-reports (3) ----------------------------------------
    ("mainwp-child-reports", "classes/class-live-update.php", 52,
     "wp_ajax_ (logged-in only) + check_ajax_referer($this->user_meta_key.'_nonce'); the handler stores a "
     "per-user 'live update' preference in the CALLER's own user meta."),
    ("mainwp-child-reports", "classes/class-connector.php", 127,
     "call_user_func_array() over connector callbacks registered by the plugin itself; the callable is not "
     "request-derived."),
    ("mainwp-child-reports", "classes/class-filter-input.php", 105,
     "call_user_func($filter_callback, $var) where $filter_callback is looked up in the class's own "
     "self::$filter_callbacks map and an unknown filter throws. Not attacker-chosen."),

    # ---- download-plugin (2) ---------------------------------------------
    ("download-plugin", "app/Plugins/Base.php", 318,
     "readfile()/unlink() of a zip the plugin just built. Entry is dpwap_plugin_init_action(), which requires "
     "is_user_logged_in() && current_user_can('activate_plugins'), and dpwap_plugin_download_action() then "
     "checks wp_verify_nonce($_GET['_wpnonce'],'bulk-plugins') AND in_array($dpwap_download, $plugins_arr) - an "
     "allowlist of installed plugin folders."),
    ("download-plugin", "app/Themes/Base.php", 69,
     "Theme twin of app/Plugins/Base.php:318, same capability + nonce + installed-theme allowlist."),

    # ---- singletons -------------------------------------------------------
    ("minimal-coming-soon-maintenance-mode", "framework/admin/settings.php", 282,
     "wp_ajax_ (logged-in) notice-dismissal handlers, each opening with check_ajax_referer('csmm_notice_nonce'); "
     "they set_transient() the plugin's own 'hide this notice' flags."),
    ("woocommerce-shipping", "src/ServiceData/ServicesErrorNotice.php", 56,
     "wp_ajax_wcshipping_dismiss_services_error dismisses an admin notice flag; no sensitive state."),
    ("wt-woocommerce-sequential-order-numbers", "includes/class-wt-seqordnum-uninstall-feedback.php", 374,
     "wp_ajax_ (logged-in) uninstall-feedback submit that wp_remote_post()s version/locale telemetry to the "
     "vendor. The URL is the hardcoded $this->api_url - not request-controlled, so this is not an SSRF."),
]

# Real, but deliberately NOT promoted. Recorded as read WITH the reason.
KEPT = [
    ("wp-postviews", "wp-postviews.php", 798,
     "REAL but low impact - kept, not submitted. wp_ajax_nopriv_postviews -> increment_views() is guarded only "
     "by check_ajax_referer('wp_postviews_nonce'), and that nonce is minted by wp_localize_script() at "
     "wp-postviews.php:170 on PUBLIC pages, so it is a public token exactly like the CF7-DTX case confirmed in "
     "this round. An unauthenticated caller can therefore do update_post_meta((int)$_POST['postviews_id'], "
     "'views', n+1) against ANY post id, including drafts and private posts. What holds the severity down: the "
     "key is fixed ('views'), the value is only ever incremented by one, and the handler returns early unless "
     "WP_CACHE is defined and views_options['use_ajax'] != 0 (default 1, so the real gate is a caching plugin). "
     "Impact is view-counter manipulation: I:L, no confidentiality. Not being written up as a submission; "
     "recorded so the next round does not re-derive it."),
    ("wp-postviews", "wp-postviews.php", 799,
     "Same handler as :798 (the nopriv twin of wp_ajax_postviews)."),
    ("simple-author-box", "inc/class-simple-author-box.php", 27,
     "REAL but trivial - kept, not submitted. wp_ajax_sab_dismiss_pointer -> dismiss_pointer_ajax() "
     "(inc/class-simple-author-box.php:116) has NO nonce and NO capability check and calls "
     "delete_option(SIMPLE_AUTHOR_POINTERS), so any authenticated subscriber can delete that option. The option "
     "only records which admin pointers were dismissed, so the effect is that admin pointers reappear. Genuine "
     "CWE-862, no meaningful security impact - not inflating it into a submission."),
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
        "at": kb._now(), "engine": "manual", "verdict": "kept_real_low_impact", "evidence": note,
    })
    kb._write_record(kb.FINDINGS_DIR, hit["id"], hit)
    print(f"KEPT {target}:{file}:{line} -> {hit['id']}")
