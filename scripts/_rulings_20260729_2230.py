#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 22:30 round (17 plugins, --pages 800)."""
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

UNREAD = Path(__file__).with_name("_unread_20260729_2230.txt")

# (plugin, file-prefix, kind, reason)  kind: "fp" = manual false positive, None = keep (true positive)
RULES = [
    # ------------------------------------------------------------ wp-phpmyadmin-extension
    ("wp-phpmyadmin-extension", "lib/phpMyAdmin/", "fp",
     "Bundled UPSTREAM phpMyAdmin, version 5.2.3 (checked libraries/classes/Version.php and "
     "composer.json; 5.2.3 is current, so this is not a stale-bundle n-day either). 66 of this plugin's "
     "77 candidates are in this tree. phpMyAdmin is a separately maintained project with its own security "
     "process and CVE stream - findings in it are neither this plugin's defect nor this venue's scope, "
     "and the code is unreachable anyway until the WP-side gate passes (see the index.php ruling). Same "
     "treatment as jetpack_vendor/. NOTE for the toolkit: precision.py suppresses vendor/ and "
     "jetpack_vendor/ but not lib/phpMyAdmin/, which is why these 66 arrived as candidates."),
    ("wp-phpmyadmin-extension", "index.php", "fp",
     "Read the whole access path, because 'phpMyAdmin inside WordPress' is worth being sure about. "
     "Entry is if_needs_redirect_to_pma() on admin_init: the ?goto_wp_phpmyadmin branch requires "
     "current_user_can('install_plugins') AND current_user_can('manage_options') before it will create "
     "the session/signon and redirect. phpMyAdmin itself is then gated a second time by "
     "WP_PHPMYADMIN_CONFIG_ADDITION(), injected into the bundled Common.php: it requires a cookie whose "
     "NAME and VALUE are 16/23-char random strings freshly generated per login into _session_temp.php, "
     "plus an IP match and a 1-hour expiry, and the whole tree lives under a 23-char random folder "
     "suffix. I checked whether a low-privilege user could learn any of those: the suffix is persisted in "
     "lib/name.php (a .php file, not served as text), the vestigial randomCookieName/randomCookieValue "
     "options are never echoed outside the capability-gated settings page, and the live gate values are "
     "not the option values at all. The path_traversal/lfi hits at :197/:201/:244/:692/:699 are the "
     "installer's own unzip/rename/delete of the bundled archive, running behind that same admin gate."),
    ("wp-phpmyadmin-extension", "default_common_inc_code.php", "fp",
     "The flagged echo is the gate's own refusal message, which interpolates "
     "$your_ip = $_SERVER['REMOTE_ADDR']. REMOTE_ADDR is set by the web server from the TCP peer, not "
     "from a request header, so it is not attacker-controlled here (the plugin does not read "
     "X-Forwarded-For). Worth escaping anyway, but not a vulnerability as shipped."),
    ("wp-phpmyadmin-extension", "library.php", "fp",
     "Puvox's shared, non-WordPress helper library. The open_redirect/header_injection hits at "
     ":104/:3722/:3795/:3804 are its generic redirect/header helpers; in this plugin every call site is "
     "inside the install_plugins+manage_options branch of if_needs_redirect_to_pma(), and the target is "
     "either $this->pma_mainpage_url (built from the plugin's own base URL) or the administrator-entered "
     "manual_pma_login_url passed through sanitize_url()."),
    ("wp-phpmyadmin-extension", "library_wp.php", "fp",
     "The XSS hit at :417 is the library's nonce_field() helper, which emits wp_create_nonce() output "
     "into a hidden input. SEPARATE OBSERVATION recorded here rather than dropped, because it is real but "
     "small: register_backend_call_actions() (:428) registers wp_ajax_<slug>_all -> ajax_backend_call(), "
     "guarded ONLY by the nonce 'Puvox_BackendCallJS', and admin_head_func() (:3133, hooked to admin_head "
     "unconditionally at :1743) prints that nonce on EVERY wp-admin page - so a Subscriber who loads "
     "profile.php can read it. What that buys is small: the reachable branches are PRO_check_key -> "
     "license_status() (an outbound POST to Puvox's fixed licensing endpoint plus an update_site_option "
     "on the license key), and do_action() on an action name prefixed 'puvox_backend_call_<slug>_' for "
     "which this plugin registers NO listeners (add_action_backend_call has zero call sites). The nopriv "
     "twin, ajax_backend_call_nopriv() (:455), has an EMPTY body. So: a Subscriber-level site-option "
     "write on a license record that the free build does not use, plus a forced outbound request - a "
     "resource-consumption shape both venues exclude. Not inflated into a claim."),

    # ------------------------------------------------------------ iubenda
    ("iubenda-cookie-law-solution", "includes/class-iubenda-settings.php", "fp",
     "The authz hits at :100/:103 are the wp_ajax_ registrations for quick_generator_api and "
     "synchronize_products. Both callbacks open with iub_verify_ajax_request(), this plugin's guard "
     "wrapper (includes/functions.php:105), which does check_ajax_referer AND "
     "current_user_can('manage_options') and wp_die(403)s otherwise - a G-4 wrapper. I checked all 17 "
     "ajax handlers this way; 16 use it. The one that does not is force_reload_radar_config, recorded "
     "separately as finding 41c98f3e65bc6d26."),
    ("iubenda-cookie-law-solution", "includes/class-iubenda-notice.php", "fp",
     "Notice registration; the dismiss handlers (iub_dismiss_general_notice, dismiss_rating_notice) both "
     "call iub_verify_ajax_request() first."),
    ("iubenda-cookie-law-solution", "includes/class-iubenda-forms.php", "fp",
     "The 'SSRF' is the consent-database call to iubenda's fixed API host; the request path and host come "
     "from plugin constants and only the payload carries site data."),

    # ------------------------------------------------------------ option-tree
    ("option-tree", "includes/ot-functions-admin.php", "fp",
     "The path_traversal hits at :3739/:3750 and the deserialize at :5068 are in the settings "
     "import/export helpers, which run from the capability-gated theme-options screen. Separately I "
     "checked all ten wp_ajax_ handlers in ot-loader.php: every one calls "
     "check_ajax_referer('option_tree', 'nonce') and none of them persists anything - add_section, "
     "add_setting, add_choice, add_layout, add_list_item, add_list_item_setting, add_the_contextual_help "
     "and add_social_links only echo an HTML fragment for the settings form, ajax_gallery_update echoes "
     "thumbnails for absint()'d attachment ids through esc_url_raw, and retrieve_google_font returns "
     "wp_json_encode of the recognised variants/subsets after a fetch from Google's fixed host. The "
     "'option_tree' nonce is minted by ot_admin_scripts(), hooked only to "
     "admin_print_scripts-post{,-new}.php and the settings page, i.e. Contributor+ - but with no write "
     "reachable behind it that does not matter."),

    # ------------------------------------------------------------ the rest
    ("health-check", "HealthCheck/", "fp",
     "Both hits are inside the Health Check admin tools. The files-integrity LFI at :254 walks WordPress's "
     "own checksum list from the .org API, and the screenshots REST route uses "
     "permission_callback => user_can_screenshot(); the plugin's loopback ajax actions are on "
     "wp_ajax_ with the plugin's own nonce and run only from its capability-gated Site Health screens."),
    ("uk-cookie-consent", "includes/controllers/", "fp",
     "class-site-scan-results-list-table.php is a WP_List_Table rendering the scan results on the "
     "plugin's admin screen; the values echoed at :256/:282 come from the plugin's own scan records, and "
     "the one REST route in this plugin uses "
     "permission_callback => consent_toggle_permissions."),
    ("facebook-messenger-customer-chat", "options.php", "fp",
     "The plugin's settings screen echoing its own saved options (page id, colour, greeting) back into "
     "the form; writing them needs the settings-page capability, and the dataflow hits at :251/:300 are "
     "that round trip."),
    ("woosidebars", "classes/class-woo-conditions.php", "fp",
     "Sidebar condition builder rendered on the WooSidebars edit screen; the one ajax action "
     "(woosidebars-toggle-advanced-items) is nonce-checked and only flips a per-user screen preference "
     "for the caller."),
    ("add-from-server", "class.add-from-server.php", "fp",
     "Worth reading closely since the plugin's whole purpose is importing files from server paths, but "
     "the gates are there: the media page is registered with add_media_page(), the request handler at "
     ":101 requires current_user_can('upload_files'), :92 requires unfiltered_html before allowing raw "
     "output, and :173/:463 require unfiltered_upload before accepting a file whose type "
     "wp_check_filetype() does not recognise. The :145 XSS hit is the breadcrumb of the currently browsed "
     "path on that same capability-gated screen."),
    ("navz-photo-gallery", "includes/", "fp",
     "apgf_edit_model and acf_photo_gallery_remove_photo both verify the plugin's nonce, and that nonce "
     "is printed only on post-edit screens (get_current_screen()->base === 'post'), i.e. Contributor+; "
     "apgf_edit_model additionally refuses anything whose post_type is not 'attachment'."),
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
