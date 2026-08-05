#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 20:30 round (50k-1M band, --pages 400)."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

UNREAD = Path(__file__).with_name("_unread_20260729_2030.txt")

# (plugin, file-prefix, kind, reason)  kind: "fp" = manual false positive, None = keep (true positive)
RULES = [
    # ---------------------------------------------------------------- KEEP
    ("backupwordpress", "backdrop/server.php", None,
     "TRUE POSITIVE, reported with honest limits. hm-backdrop registers "
     "wp_ajax_nopriv_hm_backdrop_run -> HM\\Backdrop\\Server::spawn(), and run() does "
     "call_user_func_array($data['callback'], $data['params']) where $data = "
     "get_transient('hm_backdrop-' . $_POST['key']) with NO nonce and NO capability. The key is not a "
     "secret: Task::get_unique_id() = substr(sha1(serialize($callback).serialize($params)), -28), so any "
     "visitor who knows which task is queued can compute it. What keeps this from being submittable is "
     "reachability, not the guard: the transient only lives while a task is scheduled (300s) and the only "
     "callbacks this plugin ever queues are its own backup / filesize jobs, so the realistic outcome is "
     "duplicate or early execution of work the site was already doing - a DoS shape that Patchstack and "
     "Wordfence both exclude. Recorded in the escalation notes of finding 340026d0e9133d86 rather than "
     "inflated into a second claim. NOTE: guard_sweep and engine 4 both reported ZERO unauthenticated "
     "entry points for this plugin until 2026-07-29, because a 'Ns\\Class::method' string callback matched "
     "none of the handler alternatives - fixed in scripts/guard_sweep.py and scripts/rt/authz.py with a "
     "regression test in scripts/tests/test_guard_sweep_blindspots.py."),

    # ---------------------------------------------------------------- backupwordpress (rest)
    ("backupwordpress", "admin/schedule-form-excludes.php", "fp",
     "Excluded/overall directory sizes printed on the plugin's own schedule screen; the values come from "
     "size_format() on filesystem stats, and the screen itself is behind the plugin's capability-gated "
     "admin page. The finding in this plugin this round is a different file (admin/actions.php dismiss "
     "handlers, record 340026d0e9133d86)."),

    # ---------------------------------------------------------------- jetpack-boost
    ("jetpack-boost", "app/lib/minify/", "fp",
     "The /_jb_static/ concatenator. jetpack_boost_page_optimize_get_path() rejects any URI containing "
     "'..' or a NUL byte before resolving, then maps it through Dependency_Path_Mapping->uri_path_to_fs_path() "
     "(or realpath() under PAGE_OPTIMIZE_CONCAT_BASE_DIR), and build_output() additionally requires the "
     "resolved file's extension to be css or js. So the 'LFI/path traversal/header injection' hits read "
     "only already-public stylesheets and scripts, and the header() calls emit the plugin's own fixed "
     "Content-Type/Cache-Control/ETag lines."),
    ("jetpack-boost", "jetpack_vendor/", "fp",
     "Vendored Automattic packages. The one open route guard_sweep flagged (explat /assignments, "
     "permission_callback '__return_true' reaching get_access_token()) does NOT spend the token for an "
     "anonymous caller: the connected-user branch needs BOTH $request['as_connected_user'] AND "
     "is_user_connected() for the CURRENT user, so a logged-out caller falls through to a plain "
     "wp_remote_get() against the fixed WPCOM base URL with its args appended by add_query_arg (values "
     "URL-encoded, host not controllable)."),

    # ---------------------------------------------------------------- cmp
    ("cmp-coming-soon-maintenance", "inc/render/", "fp",
     "graphic-background.php assigns $niteoCS_banner = esc_attr($_GET['background']) and then uses it "
     "ONLY as the selector of a switch with fixed cases ('0'..'4'); an unmatched value renders nothing. "
     "The theme override next to it is whitelisted with in_array($_GET['cmp_theme'], "
     "cmp_themes_available())."),
    ("cmp-coming-soon-maintenance", "niteo-cmp.php", "fp",
     "Read all three nopriv handlers plus the XSS/LFI hits in this file. cmp_get_post_detail: nonce "
     "checked, and it returns content only when get_post_status($id)==='publish' && "
     "!post_password_required($id), so no draft/private disclosure. niteo_subscribe: the nonce is skipped "
     "when $_POST['ajax'] is absent, but this is a deliberately public subscribe form and the only "
     "'credential reach' guard_sweep saw is the Mailchimp key used to subscribe the submitted address to "
     "the store's own fixed list - no key disclosure, no attacker-chosen destination. "
     "cmp_disable_comingsoon_ajax: the nonce is skipped for builder themes, but it additionally requires "
     "niteoCS_countdown_action === 'disable-cmp' AND niteoCS_counter_date < time(), i.e. the countdown the "
     "site owner configured has ALREADY expired - the visitor's browser firing it is the intended trigger, "
     "so nothing happens earlier than the owner asked for. cmp_ajax_toggle_activation is nonce- AND "
     "cmp_user_can_admin_bar_activation()-gated. The LFI hits at :830/:960 require the theme to be in "
     "cmp_themes_available(). The XSS hits at :1311/:1328/:1517/:1521/:1536 are inside "
     "cmp_check_update()/cmp_theme_update_install(), both of which start with check_ajax_referer + "
     "current_user_can('manage_options')."),

    # ---------------------------------------------------------------- child-theme-configurator
    ("child-theme-configurator", "includes/forms/tabs.php", "fp",
     "$_GET['tab'] is only COMPARED here ('parent_child_options' == $active_tab ? ...); what reaches echo "
     "is one of the plugin's own literal class strings, never the request value."),
    ("child-theme-configurator", "includes/classes/Upgrade.php", "fp",
     "admin_notice() runs sanitize_text_field() on ctc_update_key and esc_attr() before it reaches the "
     "value attribute, and the notice only renders inside wp-admin. The 'SSRF' at :154 is the plugin's own "
     "update check: the host is the constant self::$lilaeaupdateurl and only query args are appended."),
    ("child-theme-configurator", "includes/classes/Admin.php", "fp",
     "handle_file_upload() is reached only through ajax_save_postdata()/the theme screens, and every one "
     "of those starts with validate_post(), which is this plugin's guard wrapper: "
     "is_post && current_user_can('install_themes') && check_ajax_referer/check_admin_referer. A textbook "
     "G-4 wrapper - the capability is real, it is just not in the callback body."),

    # ---------------------------------------------------------------- bbpress
    ("bbpress", "includes/admin/", "fp",
     "All three admin hits are capability-gated. The converter (wp_ajax_bbp_converter_process -> "
     "process_callback) opens with check_access(), which is current_user_can('bbp_tools_import_page') + "
     "check_ajax_referer('bbp_converter_process'); the 'SSRF' at class-bbp-admin.php:1384 is the "
     "network-upgrade loop calling wp_remote_get() on each of its OWN sites' admin URLs; the two echoes "
     "at :960/:1040 pass through esc_html__()/esc_html()."),
    ("bbpress", "includes/common/template.php", "fp",
     "bbp_redirect_to_field() escapes with esc_url() before building the hidden input, and "
     "bbp_logout_link() echoes bbp_get_logout_link(), which builds an escaped wp_logout_url()."),

    # ---------------------------------------------------------------- string-locator
    ("string-locator", "includes/", "fp",
     "Every REST route in this plugin (search, save, clean, directory-structure, replace) uses "
     "permission_callback => current_user_can(String_Locator::$default_capability) via the shared "
     "StringLocator\\Base\\REST class, and the one wp_ajax_ action (install_activate_plugin) checks "
     "check_ajax_referer('string-locator-activate-instawp') then current_user_can('activate_plugins'). "
     "The file writes are the plugin's advertised purpose behind that capability."),
    ("string-locator", "views/", "fp",
     "Editor/search views rendered inside the capability-gated admin screen; the values echoed are the "
     "file contents the same capability is already allowed to read and write."),

    # ---------------------------------------------------------------- enhanced-media-library
    ("enhanced-media-library", "core/options-pages.php", "fp",
     "wpuxss_eml_apply_settings_to_network and wpuxss_eml_admin_notice_dismiss both call "
     "check_ajax_referer with a nonce minted only on the plugin's admin screens, and the notice-dismiss "
     "one writes user meta for the CALLER's own user id. The settings-import LFI hit reads "
     "$import_file['tmp_name'] - the PHP upload temp file of the request itself, not a caller-chosen path. "
     "(Also checked the three priority-0 overrides of core actions in core/taxonomies.php - delete-post, "
     "save-attachment-compat, save-attachment-order - each keeps core's own check_ajax_referer + "
     "current_user_can('delete_post'/'edit_post') checks.)"),

    # ---------------------------------------------------------------- better-font-awesome
    ("better-font-awesome", "better-font-awesome.php", "fp",
     "save_options() has no current_user_can(), but its nonce is 'better-font-awesome-options' - which is "
     "exactly what settings_fields('better-font-awesome') emits, and that call happens only on the "
     "plugin's own Settings page (add_options_page, manage_options). G-2 says decide by where the nonce is "
     "minted: it is minted admin-only, so a Subscriber cannot obtain it. Impact would in any case be three "
     "booleans (v4 shim, remove existing FA, hide admin notices)."),

    # ---------------------------------------------------------------- all-in-one-favicon
    ("all-in-one-favicon", "includes/donationloader.php", "fp",
     "getAIOFaviconTopDonations/LatestDonations are wp_ajax_ only (no nopriv) with no nonce and no "
     "capability, which is sloppy, but the reachable effect is an XML-RPC call to the author's fixed "
     "donation endpoint. The unserialize() at :150 reads back a site transient this same function wrote, "
     "and the attacker-controlled part of the key is only the suffix after the fixed 'top_'/'latest_' "
     "prefix, so no other component's data can be steered into it - the only way to control the "
     "unserialized bytes is to control the vendor's XML-RPC response, which is not an attacker position."),
    ("all-in-one-favicon", "includes/aio-favicon-backend.php", "fp",
     "getReturnLocation() echoes $_SERVER['SERVER_NAME'] . $_SERVER['REQUEST_URI'] unescaped into "
     "value=\"...\" of the PayPal donate form on the plugin's capability-gated settings page. I could not "
     "build a breakout: PHP does not decode REQUEST_URI and browsers percent-encode \" < > in the query "
     "string, and SERVER_NAME only follows the Host header on non-canonical vhosts. Ruled FP as "
     "not-demonstrably-exploitable, with the residual noted - escaping it is still the right fix."),

    # ---------------------------------------------------------------- rest
    ("header-and-footer-scripts", "shfs.php", "fp",
     "This is the plugin's advertised function: it prints the header/footer script blob that an "
     "administrator saved in jamify_hfs_insert_header / the per-post _inpost_head_script meta. Writing "
     "either needs unfiltered_html-class access on the admin screens; there is no request-controlled path "
     "into the echoed value."),
    ("a2-optimized-wp", "core/A2_Optimized_CacheDisk.php", "fp",
     "clear_dir() is a private static helper invoked with the plugin's own cache directory constants from "
     "the capability-gated cache-clear actions; the iterated path never carries a request value."),
    ("integromat-connector", "class/class-rest-request.php", "fp",
     "The upload path is only reached from Rest_Request::dispatch(), which api/authentication.php calls "
     "exclusively inside the branch where HTTP_IWC_API_KEY is present, the right length and validated by "
     "Api_Token::is_valid(), after rate-limit and payload-size checks and a per-endpoint permission check "
     "in User::set_api_user_context(). Without a key the filter either 401s (Guard::is_protected()) or "
     "returns control to core untouched."),
    ("simple-lightbox", "includes/class.admin.php", "fp",
     "plugin_update_message() runs on the wp-admin Plugins screen and echoes the update payload WordPress "
     "itself fetched from the .org API - no request input, and the screen needs update_plugins."),
]


def rule_for(target, file):
    for plugin, prefix, kind, reason in RULES:
        if target == plugin and file.replace("\\", "/").startswith(prefix.replace("\\", "/")):
            return kind, reason
    return "missing", None


LINE = re.compile(r"^\s*(\S+)\s+(.+?):(\d+)\s+\[")


def main():
    kept = fp = miss = 0
    for line in UNREAD.read_text(encoding="utf-8").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        target, file, lineno = m.group(1), m.group(2), int(m.group(3))
        kind, reason = rule_for(target, file)
        if kind == "missing":
            print("  [no rule]", target, file, lineno)
            miss += 1
            continue
        if kind is None:
            match = None
            for e in kb.load_findings():
                if (e.get("target") == target and e.get("file") == file
                        and int(e.get("line", -1)) == lineno):
                    match = e
                    break
            if not match:
                print("  [keep:not_found]", target, file, lineno)
                miss += 1
                continue
            p = kb.FINDINGS_DIR / f"{match['id']}.json"
            rec = json.loads(p.read_text(encoding="utf-8"))
            rec["manual_review"] = reason
            rec.setdefault("history", []).append(
                {"at": kb._now(), "engine": "manual", "verdict": "true_positive_documented",
                 "evidence": reason})
            p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
            kept += 1
        else:
            st = kb.mark_manual_fp(target, file, lineno, reason)
            if st == "moved":
                fp += 1
            else:
                print("  [fp:not_found]", target, file, lineno, "->", st)
                miss += 1
    print(f"kept={kept}  manual_fp={fp}  unresolved={miss}")


if __name__ == "__main__":
    main()
