#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 18:30 round (--pages 400, same band).

Reasons are evidence, not labels. KEEP = true positives folded into the confirmed record.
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
    ("wptouch", "wptouch.php", 164,
     "TRUE POSITIVE - registration of wp_ajax_disable_newsletter_notice, folded into confirmed record "
     "03b651ce160554eb. Reproduced as a subscriber with no nonce: option "
     "wptouch-disable-free-newsletter-notice created as \"1\"."),
    ("wptouch", "core/compat.php", 173,
     "TRUE POSITIVE - wp_ajax_disable_theme_incompatibility_notice, same confirmed record. Reproduced: "
     "_wptouch-disable-theme-incompat-notice became [\"phlox\"]."),
    ("wptouch", "core/compat.php", 252,
     "TRUE POSITIVE - wp_ajax_disable_plugin_incompatibility_notice, same confirmed record and the "
     "notable one: it stores $_GET['plugin'], so a subscriber's own string landed in "
     "_wptouch-disable-plugin-incompat-notice ([\"RT_INJECTED_BY_SUBSCRIBER\"])."),
]

FP = [
    # ---- wptouch (non-BAC) ------------------------------------------------------
    ("wptouch", "core/admin-load.php", 166,
     "Administrator-only screen: wptouch_admin_render_menu() is the render callback of the plugin's own "
     "admin page, so WordPress has already enforced that page's capability before it runs. The include "
     "path is WPTOUCH_ADMIN_DIR.'/pages/'.$_GET['page'].'.php' and is additionally guarded by "
     "file_exists(); per protocol F an administrator-only file include (PR:H) is not submittable."),
    ("wptouch", "core/class-wptouch-pro.php", 1391,
     "Despite the wp_ajax_nopriv_upload_file registration, handle_upload_file() begins with "
     "wp_verify_nonce($nonce,'wptouch_admin') AND current_user_can('manage_options') - both must pass "
     "before any $_FILES handling, and the destination name is sanitize_file_name()'d. The nopriv "
     "registration is sloppy but reaches nothing."),
    ("wptouch", "core/class-wptouch-pro.php", 2981,
     "No header split possible: the values are the plugin's own computed strings and PHP's header() "
     "rejects CR/LF outright; the surrounding admin AJAX path also requires manage_options."),

    # ---- yet-another-related-posts-plugin ---------------------------------------
    ("yet-another-related-posts-plugin", "classes/YARPP_Admin.php", 757,
     "Admin metabox AJAX: ajax_display_exclude_terms() is gated by "
     "check_ajax_referer('yarpp_display_exclude_terms') and the echoed term name is passed through "
     "esc_html(); the surrounding markup is the plugin's own."),
    ("yet-another-related-posts-plugin", "classes/YARPP_Admin.php", 793,
     "Same admin AJAX family (ajax_display), nonce-checked; the echoed value is the plugin's rendered "
     "related-posts template output, not raw request text."),
    ("yet-another-related-posts-plugin", "classes/YARPP_Admin.php", 768,
     "SQLi blocked by WP magic quotes (protocol H-2). get_term_ids_from_tt_ids() interpolates "
     "$taxonomy INSIDE single quotes (\"... where taxonomy = '{$taxonomy}' ...\") and the caller passes "
     "$_REQUEST['taxonomy'] without wp_unslash(), so a quote arrives already escaped as \\' and cannot "
     "close the literal; the only other interpolated part is join(',', wp_parse_id_list($tt_ids)), which "
     "is integers. Recorded because the shape is one line away from being real: if a future refactor "
     "adds wp_unslash() or moves $taxonomy into an unquoted context, this becomes an injection. "
     "NOTE also checked: the ajax_register() block is NOT capability-gated (only DOING_AJAX), and "
     "ajax_optin_enable/ajax_optin_disable have a nonce and no capability check - but no code in the "
     "plugin ever mints 'yarpp_optin_enable'/'yarpp_optin_disable' nonces (grepped .php and .js), so "
     "they are unreachable dead endpoints rather than a subscriber-level option write."),

    # ---- supreme-modules-for-divi ------------------------------------------------
    ("supreme-modules-for-divi", "includes/class-dsm-supreme-modules-for-divi.php", 532,
     "Divi builder context: the value is module output assembled from the post's own builder settings, "
     "which only an editor of that post can write."),
    ("supreme-modules-for-divi", "includes/class-dsm-supreme-modules-for-divi.php", 559,
     "Same Divi module rendering path."),
    ("supreme-modules-for-divi", "includes/modules/CalderaForms/includes/dropdown/field.php", 21,
     "Admin/builder field template for the Caldera Forms module; the printed values are the field "
     "definitions the builder user configured. NOTE on the two nopriv endpoints in this plugin "
     "(dsm_load_cf7_library, dsm_load_caldera_forms): both require "
     "wp_verify_nonce($_POST['et_admin_load_nonce'],'et_admin_load_nonce'), which is Divi's BUILDER "
     "nonce - minted for users who can open the Divi builder, not for anonymous visitors."),

    # ---- sticky-header-effects-for-elementor -------------------------------------
    ("sticky-header-effects-for-elementor", "includes/dashboard/class-she-dashboard-ajax.php", 648,
     "Not SSRF - host allowlist: $api_url comes from $_POST but the handler runs "
     "wp_parse_url($api_url) and refuses unless in_array($parsed_host, $allowed_hosts, true) before "
     "wp_remote_post() is reached (class-she-dashboard-ajax.php:593-603)."),
    ("sticky-header-effects-for-elementor", "includes/dashboard/class-she-dashboard-ajax.php", 652,
     "Same allowlisted destination, GET branch of the same function."),
    ("sticky-header-effects-for-elementor", "includes/notices/class-she-deactivate-feedback.php", 305,
     "Deactivation-survey POST to the vendor's own fixed endpoint; no request-controlled component in "
     "the URL, and the handler is admin-side."),

    # ---- yikes product tabs -------------------------------------------------------
    ("yikes-inc-easy-custom-woocommerce-product-tabs", "admin/class.yikes-woo-saved-tabs.php", 26,
     "Every one of the four AJAX handlers starts with check_ajax_referer() against its own action "
     "('yikes_woo_save_tab_as_reusable_nonce', '..._fetch_reusable_tabs_nonce', "
     "'..._fetch_reusable_tab_nonce', '..._delete_reusable_tab_nonce'), and those tokens are printed "
     "only on the WooCommerce product edit screen, which needs edit_products. A subscriber cannot mint "
     "them for their own session."),
    ("yikes-inc-easy-custom-woocommerce-product-tabs", "admin/class.yikes-woo-generate-html.php", 50,
     "Admin template generator: the interpolated values are the saved tab titles/content an authorised "
     "product editor stored, rendered back into the product edit screen."),

    # ---- wp-nested-pages ----------------------------------------------------------
    ("wp-nested-pages", "app/Redirects.php", 79,
     "Not an open redirect: the target is built with add_query_arg() from the CURRENT admin URL, so the "
     "host is always the site's own; $_GET['parent_post_type'] only becomes part of the 'page' query "
     "value. NOTE worth keeping about this plugin: its 24 AJAX actions are registered dynamically "
     "(array of names -> Listener class), which is why guard_sweep sees zero entry points, and only 7 of "
     "26 listeners call current_user_can. That is not a gap: the capability checks live one layer down "
     "in the repositories - PostRepository::emptyTrash() does current_user_can('delete_page'/"
     "'delete_posts', $id) per post and PostUpdateRepository::updateOrder() returns early unless "
     "UserRepository::canSortPosts(). Guards can live in the data layer; grep there before calling a "
     "listener unguarded."),

    # ---- widget-css-classes --------------------------------------------------------
    ("widget-css-classes", "includes/widget-css-classes-settings.class.php", 282,
     "Settings screen include of the plugin's own view file chosen from a fixed map; the page is "
     "registered with add_options_page (manage_options)."),

    # ---- wp-crontrol ----------------------------------------------------------------
    ("wp-crontrol", "src/bootstrap.php", 1715,
     "Administrator-only screen. Every entry point in this plugin checks current_user_can('manage_options') "
     "first, and the PHP-cron-event paths additionally require current_user_can('edit_files'); the "
     "flagged echo renders the plugin's own event table on that screen."),

    # ---- luckywp-table-of-contents ---------------------------------------------------
    ("luckywp-table-of-contents", "core/wp/Settings.php", 426,
     "Admin settings screen echoing the plugin's own stored option values, behind the plugin's "
     "options page capability."),
]


def main():
    kept = fp = miss = 0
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
        p = kb.FINDINGS_DIR / f"{match['id']}.json"
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec["manual_review"] = reason
        rec.setdefault("history", []).append(
            {"at": kb._now(), "engine": "manual", "verdict": "true_positive_folded", "evidence": reason})
        p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        kept += 1

    for target, file, line, reason in FP:
        st = kb.mark_manual_fp(target, file, line, reason)
        if st == "moved":
            fp += 1
        else:
            print("  [fp:not_found]", target, file, line)
            miss += 1

    print(f"kept(true-positive, folded)={kept}  manual_fp={fp}  not_found={miss}")


if __name__ == "__main__":
    main()
