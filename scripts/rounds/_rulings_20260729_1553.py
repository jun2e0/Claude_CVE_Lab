#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 16:00 round (installs 50k-500k band).

Every entry was read in source before being ruled. Reasons are the evidence, not a label -
future scans use them to learn the pattern (kb.mark_manual_fp / manual_review).

Two lists:
  KEEP  - true positives that are NOT false alarms but are already carried by a confirmed
          record (same defect, one patch). They are marked manual_review so coverage_reconcile
          counts them as read-and-kept instead of UNREAD, without inflating "confirmed".
  FP    - manually ruled false positives.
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

KEEP = [
    ("wpdatatables", "controllers/wdt_functions.php", 407,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdtHideRating). Dynamically "
     "reproduced as a subscriber with no nonce; one patch (cap+nonce) fixes this and its five siblings."),
    ("wpdatatables", "controllers/wdt_functions.php", 419,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdt_remove_forminator_notice -> "
     "wdtShowForminatorNotice='no', reproduced as subscriber)."),
    ("wpdatatables", "controllers/wdt_functions.php", 430,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdt_remove_promo_notice -> "
     "wdtShowPromoDiscountNotice='no', reproduced as subscriber)."),
    ("wpdatatables", "controllers/wdt_functions.php", 441,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdt_remove_bundles_notice -> "
     "wdtShowBundlesNotice='no', reproduced as subscriber)."),
    ("wpdatatables", "controllers/wdt_functions.php", 514,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdtHideSimpleTableAlert -> "
     "wdtSimpleTableAlert=false, reproduced as subscriber)."),
    ("wpdatatables", "controllers/wdt_functions.php", 527,
     "TRUE POSITIVE - folded into confirmed record c550539275379cf3 (wdtTempHideRating -> "
     "wdtTempFutureDate=+7d, reproduced as subscriber)."),
    ("complianz-terms-conditions", "class-review.php", 92,
     "TRUE POSITIVE - this is the registration line of the handler confirmed as record "
     "767c19db3734daa3 (wp_ajax_dismiss_review_notice, no nonce, no capability). Dynamically "
     "reproduced as a subscriber: both the 'dismiss' and 'later' branches wrote their options."),
]

FP = [
    # ---- polldaddy (Crowdsignal) -------------------------------------------------
    ("polldaddy", "ajax.php", 51,
     "Admin-only + nonce. Polldaddy_Ajax::ajax_upload_image() starts with check_admin_referer('send-media'), "
     "and the flagged file_get_contents() reads get_attached_file($attach_id) only inside an "
     "is_private_blog() branch that additionally requires get_post_type()=='attachment' and "
     "current_user_can('read_post', $attach_id). No path from the request reaches an arbitrary file."),
    ("polldaddy", "ajax.php", 57,
     "Admin-only + nonce (check_admin_referer('send-media')). The echoed value is "
     "urldecode($response->upload_result) coming back from the Crowdsignal API client, not from the "
     "request, and the handler is wp_ajax_ only (no nopriv)."),
    ("polldaddy", "ajax.php", 116,
     "Admin-only + nonce (check_admin_referer('add-answer')). $_POST['src'] is concatenated into an "
     "<img src> in the answer-row HTML, so it IS an unescaped reflection - but it is reachable only by a "
     "user who already holds the 'add-answer' nonce for their own session, i.e. an authenticated "
     "poll editor reflecting into their own response. Per protocol F: nonce-gated self-XSS, not "
     "submittable; the nonce is minted on the poll editor screen, which subscribers cannot load."),
    ("polldaddy", "partials/poll-edit-form.php", 31,
     "Admin screen template. The file is included from the Crowdsignal poll editor page, which is "
     "registered with add_menu_page/add_submenu_page under an 'edit_posts'+ capability and rendered "
     "only after check_admin_referer on save; the values printed are poll fields fetched from the "
     "Crowdsignal API for the poll the editor is already authorised to edit."),
    ("polldaddy", "partials/poll-edit-form.php", 250,
     "Same admin-only poll editor template (answer rows rendered from the API response for a poll the "
     "current user is editing); not reachable without the plugin's admin page capability."),
    ("polldaddy", "partials/poll-edit-form.php", 251,
     "Same admin-only poll editor template (answer rows rendered from the API response)."),
    ("polldaddy", "partials/poll-edit-form.php", 325,
     "Same admin-only poll editor template (media/answer block rendered from the API response)."),
    ("polldaddy", "partials/poll-edit-form.php", 326,
     "Same admin-only poll editor template (media/answer block rendered from the API response)."),
    ("polldaddy", "partials/poll-edit-form.php", 388,
     "Same admin-only poll editor template (answer block rendered from the API response)."),
    ("polldaddy", "partials/poll-edit-form.php", 389,
     "Same admin-only poll editor template (answer block rendered from the API response)."),
    ("polldaddy", "polldaddy.php", 278,
     "A2 hardcoded destination: wp_remote_post( polldaddy_api_url('/key'), ...) - the URL is built by "
     "the plugin's own helper from the fixed Crowdsignal API host; only the BODY (blog name, account "
     "e-mail, password) is variable. No request-controlled component reaches the URL, so this is not SSRF."),
    ("polldaddy", "polldaddy-org.php", 177,
     "A2 hardcoded destination: identical wp_remote_post( polldaddy_api_url('/key') ) in the .org "
     "variant of the class. Destination host is a constant."),
    ("polldaddy", "polldaddy.php", 4705,
     "Admin error screen. The echoed values are the site's own stored options (polldaddy_api_key, "
     "pd-usercode-*, pd-rating-*) printed on the plugin's settings page for an administrator to copy "
     "into a support ticket; no request input is echoed and the page is capability-gated."),

    # ---- iwp-client (InfiniteWP Client) -----------------------------------------
    ("iwp-client", "init.php", 446,
     "Not an HTML context and not attacker-controlled: iwp_mmb_response() echoes $txt, the plugin's own "
     "serialized/JSON response envelope for the management panel, with Content-Type set for the agent "
     "protocol. Reaching it at all requires authenticate_message() to have verified an openssl signature "
     "made with the paired panel private key."),
    ("iwp-client", "init.php", 456,
     "Same iwp_mmb_response() exit path (exit($txt)) - agent protocol payload, post-signature-verification."),
    ("iwp-client", "init.php", 2231,
     "Fixed path, no request input: the unlink target is getenv('HOME').'/.rnd' inside the OpenSSL "
     "seed-file cleanup helper. Nothing from the request reaches the filename."),
    ("iwp-client", "init.php", 2880,
     "G-3 callback is a literal: call_user_func_array('json_encode', $args) - the callback name is the "
     "hardcoded string 'json_encode'; only the data argument varies."),
    ("iwp-client", "init.php", 2887,
     "G-3 callback is a literal: the second call_user_func_array('json_encode', $args) in the same "
     "compatibility wrapper."),
    ("iwp-client", "core.class.php", 344,
     "G-3 callback from an internal map + post-auth: call_user_func($this->iwp_mmb_pre_init_actions[$action]) "
     "resolves $action against the plugin's own hardcoded action->function table (iwp_mmb_init_actions / "
     "iwp_mmb_pre_init_actions in core.class.php), and register_action_params() is only reached after "
     "iwp_mmb_parse_request() ran authenticate_message() (openssl_verify against the stored panel public "
     "key). The two pre-auth actions, add_site and readd_site, return before this point and are themselves "
     "gated on a matching iwp_client_activate_key stored by the administrator. NOTE: this is the same file "
     "that contains eval($params['code']) via the 'execute_php_code' action - that action lives in the "
     "post-authentication table and was checked for a pre-auth path; there is none in 1.13.6."),
    ("iwp-client", "backup/backup.core.class.php", 431,
     "G-3 callback not tainted: call_user_func($logging_function, $logline) - $logging_function is the "
     "internal logger callable chosen by the backup engine, never a request value."),
    ("iwp-client", "lib/amazon_s3_bwd_comp/sdk.class.php", 1554,
     "Vendored third-party library (AWS SDK backwards-compat bundle) reached only from the backup "
     "engine's own S3 destination code, itself behind the signed agent protocol."),

    # ---- fileorganizer ----------------------------------------------------------
    ("fileorganizer", "main/ajax.php", 307,
     "G-2 decided by where the nonce is minted: fileorganizer_hide_promo() has only "
     "check_admin_referer('fileorganizer_promo_nonce','security'), but that nonce is created in "
     "main/promo.php, which renders inside the plugin's admin promo notice. WordPress nonces are bound "
     "to the requesting user, so a subscriber cannot use a token minted for an administrator and cannot "
     "get the promo markup rendered for themselves. Effect if it were reachable is a single boolean "
     "option (fileorganizer_promo_time)."),
    ("fileorganizer", "manager/php/elFinder.class.php", 1026,
     "Vendor library (elFinder) behind the plugin's own gate: every elFinder command is routed through "
     "wp_ajax_fileorganizer_file_folder_manager, which calls check_admin_referer('fileorganizer_ajax') "
     "and then current_user_can(fileorganizer_get_capability()) = 'activate_plugins'. That is "
     "administrator-only, and an administrator legitimately has a file manager."),
    ("fileorganizer", "manager/php/elFinder.class.php", 1166,
     "Same elFinder connector path, same administrator-only gate (activate_plugins + nonce)."),
    ("fileorganizer", "manager/php/elFinder.class.php", 1183,
     "Same elFinder connector path, same administrator-only gate (activate_plugins + nonce)."),
    ("fileorganizer", "manager/php/elFinder.class.php", 1273,
     "Same elFinder connector path, same administrator-only gate (activate_plugins + nonce)."),
    ("fileorganizer", "manager/php/elFinder.class.php", 4248,
     "Same elFinder connector path, same administrator-only gate (activate_plugins + nonce)."),
    ("fileorganizer", "manager/php/elFinderConnector.class.php", 160,
     "Vendor elFinder connector dispatcher; it is instantiated only inside the plugin's guarded AJAX "
     "handler (nonce + activate_plugins), never from a URL of its own."),
    ("fileorganizer", "manager/php/elFinderVolumeGoogleDrive.class.php", 630,
     "Vendor elFinder volume driver for Google Drive - not registered by this plugin's config (only "
     "LocalFileSystem and Trash volumes are configured) and, in any case, behind the same admin gate."),
    ("fileorganizer", "manager/php/editors/ZohoOffice/editor.php", 90,
     "Vendor elFinder editor plugin, doubly unreachable: it is dispatched only through the guarded "
     "elFinder connector, and its init() returns an error immediately unless "
     "ELFINDER_ZOHO_OFFICE_APIKEY is defined - fileorganizer never defines it."),
    ("fileorganizer", "manager/php/editors/ZohoOffice/editor.php", 203,
     "Same vendor editor (save()); reachable only as an elFinder editor command behind the plugin's "
     "nonce + activate_plugins gate."),
    ("fileorganizer", "manager/php/editors/ZohoOffice/editor.php", 219,
     "Same vendor editor (chk()); same gate, and the API key constant is never defined."),

    # ---- wpdatatables (non-BAC candidates) --------------------------------------
    ("wpdatatables", "controllers/wdt_admin_ajax_actions.php", 254,
     "Admin-only + nonce: wdtCreateSimpleTable() is registered as wp_ajax_ only and its handler begins "
     "with the plugin's capability+nonce check block; the echoed string is admin_url(...) with an "
     "integer table id generated server-side, not request text."),
    ("wpdatatables", "lib/matthiasmullie/minify/bin/minifycss", 41,
     "Not web-reachable: this is a CLI entry script of the vendored matthiasmullie/minify package "
     "(shebang + getopt), never included by the plugin at runtime."),
    ("wpdatatables", "lib/matthiasmullie/minify/bin/minifyjs", 41,
     "Not web-reachable: CLI entry script of the vendored minifier, same as minifycss."),
    ("wpdatatables", "source/class.wdtconfigcontroller.php", 231,
     "Prepared, not concatenated: the query is built as $wpdb->prepare('SELECT * FROM ..._columns WHERE "
     "table_id = %d ' . $qWhere . ' ORDER BY pos', $params) where $qWhere is assembled purely from '%s' "
     "placeholders (one per column) and every column value is passed through $params. The dataflow "
     "engine followed $tableId into the function and stopped at get_results without modelling prepare()."),

    # ---- newsletter -------------------------------------------------------------
    ("newsletter", "emails/emails.php", 211,
     "By design, admin-authored content: echo apply_filters('newsletter_view_message', $message) is the "
     "'view this newsletter online' renderer. $message is the campaign HTML composed by an administrator "
     "in the newsletter editor; the request only selects WHICH campaign, and that selection is gated "
     "(status='new' is 404, private campaigns require a matching subscriber row in the sent table)."),
    ("newsletter", "emails/emails.php", 283,
     "Admin-only + nonce: the include of $theme['dir'].'/theme.php' sits in the 'emails-preview' branch, "
     "which first calls $this->is_allowed() (administrator or a role the admin whitelisted) and then "
     "check_admin_referer('view'). $theme comes from the themes registry keyed by the requested id, not "
     "from a raw path."),
    ("newsletter", "emails/emails.php", 326,
     "Same admin-only theme rendering path (theme-text.php include) behind is_allowed() + nonce."),
    ("newsletter", "emails/emails.php", 373,
     "Same admin-only theme rendering path (theme.php include for the composer preview)."),
    ("newsletter", "emails/emails.php", 382,
     "Same admin-only theme rendering path (theme-text.php include for the text part)."),
    ("newsletter", "emails/new.php", 31,
     "Admin page template: emails/new.php is the 'create newsletter' admin screen, included from the "
     "plugin's admin menu callback which requires is_allowed(); the theme include path comes from the "
     "themes registry."),
    ("newsletter", "emails/new.php", 40,
     "Same admin 'create newsletter' screen, theme registry include."),
    ("newsletter", "emails/new.php", 74,
     "Same admin 'create newsletter' screen, theme registry include."),
    ("newsletter", "emails/new.php", 83,
     "Same admin 'create newsletter' screen, theme registry include."),
    ("newsletter", "emails/new.php", 145,
     "Same admin 'create newsletter' screen, theme registry include."),
    ("newsletter", "includes/controls.php", 2040,
     "Not tainted output: echo 'tnp_controls_init(' . wp_json_encode($config) . ');' - the value is "
     "JSON-encoded (which escapes </script> as <\\/script>) and $config holds the admin form's own tab "
     "state, on an is_allowed()-gated admin screen."),
    ("newsletter", "main/automatednav.php", 10,
     "Admin nav template: the echoed expression is a COMPARISON ($p === 'newsletter_x' ? 'active' : ''), "
     "so the emitted string is one of two literals; $_GET['page'] itself is never printed."),
    ("newsletter", "main/automatednav.php", 11,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/automatednav.php", 12,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/automatednav.php", 13,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/autorespondernav.php", 16,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/autorespondernav.php", 17,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/autorespondernav.php", 18,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/autorespondernav.php", 20,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "main/autorespondernav.php", 22,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 6,
     "Admin nav template: <?php echo $p === '...' ? 'active' : '' ?> - two literals, $_GET['page'] not printed."),
    ("newsletter", "subscription/nav.php", 7,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 8,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 9,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 10,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 11,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 13,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 15,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 17,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/nav.php", 19,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "system/nav.php", 6,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "system/nav.php", 12,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "system/nav.php", 13,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "system/nav.php", 19,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "system/nav.php", 21,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "emails/nav.php", 11,
     "Admin nav template, same comparison-only echo pattern."),
    ("newsletter", "subscription/page.php", 83,
     "No break-out from the JS string: alert(\"<?php echo addslashes(strip_tags($alert)); ?>\") with "
     "$alert = stripslashes($_REQUEST['alert']). strip_tags() removes </script> and any tag, addslashes() "
     "escapes \" \\ and '; a raw newline only produces a JS syntax error (the string terminates, nothing "
     "attacker-supplied executes). Tried \\\" and backslash-doubling: addslashes escapes the backslash "
     "first, so the quote stays escaped."),
    ("newsletter", "system/status.php", 396,
     "Self-XSS only: $ip = gethostbyname($_SERVER['HTTP_HOST']) (gethostbyname returns its input when "
     "resolution fails) is echoed on the plugin's System Status admin page. The Host header belongs to "
     "the requesting administrator's own browser - an attacker cannot set another user's Host - so there "
     "is no cross-user vector, and the page itself needs is_allowed()."),
    ("newsletter", "statistics/statistics.php", 253,
     "Open redirect is signature-gated and header injection is impossible. tracking() decodes nltr, and "
     "for any host !== the blog host it requires signature == md5(email_id;user_id;url;anchor;secret_key) "
     "or dies 404. I tested the parse_url()/browser discrepancy candidates in the lab's own PHP 8.3: "
     "'http://host:8080\\\\@evil.com', '...%00@evil.com' and '...\\t@evil.com' all make parse_url return "
     "host='evil.com' (so they fail the same-host branch and still need the signature), and "
     "'http://host:8080#@evil.com' keeps the browser on the blog host. For the header: PHP's header() "
     "rejects any value containing CR or LF, so the unescaped 'Location: '.$url cannot split the response."),

    # ---- brizy ------------------------------------------------------------------
    ("brizy", "admin/feedback.php", 9,
     "G-2 decided by where the nonce is minted: ajax_dismiss_notice() has only "
     "check_ajax_referer('brizy-admin-nonce'), but that nonce is created in Brizy_Admin_Main::"
     "action_register_static(), and Brizy_Admin_Main's constructor returns early unless "
     "Brizy_Editor_User::is_user_allowed() (administrator, or edit_post on the current post). Nonces are "
     "per-user, so a subscriber can neither obtain nor forge one. Effect would be a transient that hides "
     "the plugin's own rating notice."),
    ("brizy", "editor/forms/api.php", 318,
     "Intended anonymous form upload, and the WordPress mime gate holds: submit_form is nopriv by design "
     "(website visitors submit forms) and handleFileTypeFields() calls wp_handle_upload($f, "
     "['test_form'=>false]). test_form only disables the form-token check, NOT wp_check_filetype_and_ext, "
     "so for a logged-out caller the allowed set is get_allowed_mime_types() - no .php/.phtml/.svg/.html. "
     "The upload also requires an existing form id created by an administrator. Per S H-5 gate 2 this "
     "fails the 'attacker controls extension' requirement."),
    ("brizy", "editor/forms/api.php", 335,
     "Same anonymous form-upload path (wp_insert_attachment for the file wp_handle_upload already "
     "type-checked); the attachment is created under wp_upload_dir() with the sanitised name."),
    ("brizy", "admin/blocks/api.php", 164,
     "Editor-only: actionUploadBlocks() calls $this->verifyAuthorization(self::nonce) and the whole "
     "blocks API is registered only inside the is_user_allowed() branch (administrator or edit_post); "
     "the uploaded file goes through wp_handle_upload before Brizy_Editor_Zip_Archiver reads it."),

    # ---- page-optimize ----------------------------------------------------------
    ("page-optimize", "service.php", 41,
     "Traversal is blocked before any file op: page_optimize_get_path() rejects any uri containing '..' "
     "or a NUL byte, then resolves it with realpath() under the concat base dir / ABSPATH (or through "
     "Page_Optimize_Dependency_Path_Mapping), and page_optimize_get_mime_type() restricts the extension "
     "to the js/css allowlist. Serving site-local .js/.css is the entire purpose of the /_static/ handler."),
    ("page-optimize", "service.php", 49,
     "Same /_static/ concatenation handler - '..'/NUL rejected, realpath-anchored, extension allowlisted."),
    ("page-optimize", "service.php", 53,
     "Header injection not possible: the values put into headers are computed (mime type from the "
     "extension allowlist, Last-Modified from stat(), ETag from md5), and PHP's header() refuses any "
     "value containing CR/LF."),
    ("page-optimize", "service.php", 55,
     "Same /_static/ handler: the emitted bytes are the contents of an allowlisted .js/.css file that "
     "already exists under the site root, with Content-Type set from the same allowlist."),
    ("page-optimize", "service.php", 74,
     "Same path guard as above ('..'/NUL rejected + realpath + extension allowlist); the flagged "
     "expression is the loop over the resolved, validated paths."),
    ("page-optimize", "service.php", 185,
     "Same /_static/ handler (file_get_contents of an already-validated allowlisted path)."),

    # ---- widget-importer-exporter ----------------------------------------------
    ("widget-importer-exporter", "includes/import.php", 143,
     "Capability + nonce: wie_upload_import_file() is reached only from the "
     "'load-tools_page_widget-importer-exporter' hook, which WordPress fires after verifying the "
     "'edit_theme_options' capability required by add_management_page(), and the function's first "
     "statement is check_admin_referer('wie_import','wie_import_nonce'). The .wie extension is checked "
     "with wp_check_filetype_and_ext before wp_handle_upload."),
    ("widget-importer-exporter", "includes/import.php", 187,
     "Same admin-only import flow: the path handed to wie_process_import_file() is $file_data['file'] "
     "returned by wp_handle_upload (inside wp_upload_dir), not a request string; the file is unlinked "
     "right after being read."),
    ("widget-importer-exporter", "includes/import.php", 191,
     "Same admin-only import flow (the unlink of the temporary uploaded .wie file that wp_handle_upload "
     "just created)."),

    # ---- backup (JetBackup) -----------------------------------------------------
    ("backup", "src/JetBackup/Restore/restore.template.php", 28,
     "Not directly reachable: line 2 of the file is `if(!defined('__JETBACKUP_RESTORE__')) exit;`, so "
     "requesting the .php file over HTTP exits immediately; it is included by the restore runner after "
     "the plugin has already authorised the operation."),
    ("backup", "src/JetBackup/Restore/restore.template.php", 53,
     "Same file, same direct-access guard. Additionally the template dies before emitting any HTML "
     "unless $_REQUEST['id'] matches an existing restore queue whose status is "
     "STATUS_RESTORE_WAITING_FOR_RESTORE, and the queue's unique id is generated by "
     "Util::generateUniqueId()."),
    ("backup", "src/JetBackup/ResumableTask/ResumableTask.php", 190,
     "G-3 callback not tainted: call_user_func_array($func, [$key,$value,$total]) where $func is the "
     "closure the calling task passed to the resumable-task runner; only the record data varies. The "
     "AJAX entry (wp_ajax_jetbackup_api) is gated by is_user_logged_in + manage_options + nonce in "
     "Ajax::_init()."),

    # ---- use-any-font -----------------------------------------------------------
    ("use-any-font", "includes/functions/uaf_font_functions.php", 53,
     "Administrator-only and the filename is regenerated: the font save routine runs from "
     "uaf_trigger_actions(), whose whole body is inside current_user_can('manage_options') plus a "
     "per-action wp_verify_nonce. The written name is sanitize_file_name(rand(0,9999).$font_name) with "
     "the extension forced to woff/woff2, under the plugin's own uploads dir; the content is fetched "
     "with wp_safe_remote_get()."),
    ("use-any-font", "includes/views/uaf_main.php", 33,
     "Admin page template with a fixed tab map: include($uaf_tabs[$currentTab]['path']) indexes a "
     "hardcoded array of five known tab files, and the page itself is registered with add_menu_page(..., "
     "'manage_options', ...). A tab key outside the map yields no path, not an attacker path."),

    # ---- wp-consent-api ---------------------------------------------------------
    ("wp-consent-api", "inc/api-functions.php", 323,
     "setcookie(), not header(), and the value is JSON-encoded: "
     "setcookie($name, wp_json_encode($consented_services), ...). wp_json_encode escapes control "
     "characters, and PHP's setcookie() itself rejects CR/LF in name and value. The service key is "
     "sanitised upstream before it reaches the array."),

    # ---- independent-analytics --------------------------------------------------
    ("independent-analytics", "IAWP/Admin_Page/Visitor_Page.php", 25,
     "Admin page + integer id: the visitor page is rendered inside the plugin's capability-checked admin "
     "screen, it returns early when visitor_id() is null, and visitor_id() casts to ?int - so the value "
     "concatenated into the title is an integer, not text. NOTE from the same plugin: "
     "iawp-click-endpoint.php is a standalone unauthenticated file whose $body['siteId'] (exactly 8 "
     "chars) is appended to a filename, but it exits at `if (!$cache->is_pro())` and the free build "
     "never writes an is_pro=true click config, so it is dead code here."),

    # ---- yoast-test-helper ------------------------------------------------------
    ("yoast-test-helper", "src/plugin-toggler.php", 201,
     "Encoded output on an admin-only, nonce-checked AJAX action: "
     "echo WPSEO_Utils::format_json_encode($response) - the response array is built from the plugin's "
     "own toggler config and JSON-encoded before printing."),
]


def main():
    kept = fp_moved = miss = 0
    for target, file, line, reason in KEEP:
        match = None
        for e in kb.load_findings():
            if (e.get("target") == target and e.get("file") == file
                    and int(e.get("line", -1)) == int(line)):
                match = e
                break
        if not match:
            print("  [keep:not_found]", target, file, line)
            miss += 1
            continue
        fid = match["id"]
        p = kb.FINDINGS_DIR / f"{fid}.json"
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec["manual_review"] = reason
        rec.setdefault("history", []).append(
            {"at": kb._now(), "engine": "manual", "verdict": "true_positive_folded", "evidence": reason})
        p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        kept += 1

    for target, file, line, reason in FP:
        st = kb.mark_manual_fp(target, file, line, reason)
        if st == "moved":
            fp_moved += 1
        else:
            print("  [fp:not_found]", target, file, line)
            miss += 1

    print(f"kept(true-positive, folded)={kept}  manual_fp={fp_moved}  not_found={miss}")


if __name__ == "__main__":
    main()
