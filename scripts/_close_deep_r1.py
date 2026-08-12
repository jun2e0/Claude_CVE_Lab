#!/usr/bin/env python3
"""Close deep-series round 1 (band 10k-100k, seed 30011).

Zero submittable / zero dynamically-confirmed. Deep pass: full entry-point reads on
the top targets + nonce-provenance tracing + n-day check on yellow-pencil (CVE-2019-10945)
+ payment-webhook validation-chain read on payfast. Per-(target,class) verdicts below.
One honest non-FP note recorded as low-impact: accessible-poetry's unauth handler is a
genuine CWE-862 but only toggles a cosmetic admin-panel status flag (no security impact).
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_r1.txt").read().split())

REASON = {
 # ── yellow-pencil-visual-theme-customizer 7.6.7 ───────────────────────
 ("yellow-pencil-visual-theme-customizer","options_write"): "Post-CVE-2019-10945 hardened build. wyp_options_controller (admin_init) now wraps its whole body in current_user_can('edit_theme_options'); every wp_ajax_wyp_* write handler (wyp_save_live_option / wyp_ajax_save / wyp_preview_data_save / wyp_add_animation / wyp_save_comments_option) checks current_user_can('edit_theme_options') + check_admin_referer('wyp_editor_nonce'). edit_theme_options is admin-only; the nonce is minted only in editor/editor.php which loads behind that same cap (YP_DEMO_MODE needs the vendor-only WT_DEMO_MODE constant, unreachable on real installs). Admin self-service. FP.",
 ("yellow-pencil-visual-theme-customizer","file_delete"): "wyp_delete_stylesheet_live / custom.css writes go through the same current_user_can('edit_theme_options') + wyp_editor_nonce (or wyp_live_styles_delete_nonce) gate. Admin-only. FP.",
 ("yellow-pencil-visual-theme-customizer","xss"): "The flagged echoes are the stored CSS/options rendered by wyp_out_mode etc.; those values are written only through the edit_theme_options+nonce handlers above (admin authoring their own site CSS). wyp_unsplash_api's download_url($_POST['wyp_link']) SSRF requires current_user_can('upload_files') AND the admin-minted wyp_editor_nonce, so a non-admin cannot reach it. No low-priv write path. FP.",

 # ── woocommerce-payfast-gateway 1.7.7 ─────────────────────────────────
 ("woocommerce-payfast-gateway","broken_access_control"): "check_itn_response (woocommerce_api_wc_gateway_payfast) is unauthenticated BY DESIGN (PayFast posts the ITN). handle_itn_request gates every order action behind a $payfast_error flag set by: signature check, source-IP check, and validate_response_data() which POSTs the payload back to PayFast's server and requires a 'VALID' reply (a real server-to-server confirmation an attacker cannot forge). It further verifies amounts_equal(amount_gross, order_total) and custom_str1===order_key (a per-order secret) and 'already completed'. Even though the signature is forgeable when no passphrase is set and is_valid_ip trusts X-Forwarded-For (a defense-in-depth weakness worth a vendor hardening note), the server-side validate_response_data + order_key secret + amount check independently block a forged/replayed ITN. No payment bypass. FP (guard is the ITN validation chain, not a WP nonce/cap).",

 # ── accessible-poetry 5.4.0 ───────────────────────────────────────────
 ("accessible-poetry","broken_access_control"): "acwp_toolbar_connect_callback is registered for wp_ajax_nopriv_ with no nonce/cap -- a genuine CWE-862 missing authorization -- BUT it only does update_option('acwp_toolbar_api_status', 'yes'|'no'): a FIXED option name set to a FIXED boolean, and that option is read only to render a status indicator on the admin panel (panel.php:795/808), with no effect on the front end or on access control. Negligible security impact (an unauth visitor can flip a cosmetic admin-panel badge). Recorded as low-impact missing-auth; not submittable (no meaningful impact / not VDP-eligible).",
 ("accessible-poetry","xss"): "acwp_readable_custom / acwp_contrast_links / acwp_toolbar_side are echoed unescaped on the front end (e.g. font-family in a <style> block), but they are written only via register_setting (Settings API / wp/v2/settings), which requires manage_options; the sole unauth handler writes only acwp_toolbar_api_status. Admin self-XSS, no low-priv/unauth write path to these keys. FP.",

 # ── hester-core 1.1.9 ─────────────────────────────────────────────────
 ("hester-core","privilege_escalation"): "wp_insert_user in the bundled WordPress Importer (demo-library) runs only via wp_ajax_hester_core_import_step, gated by current_user_can('manage_options') (class-hester-demo-importer.php:105) with no nopriv registration. Standard theme-demo WXR import, admin-only. FP.",
 ("hester-core","xss"): "The importer echoes are escaped (esc_html on author_display_name at :491) or behind IMPORT_DEBUG; the customizer/options/widgets import 'wpforms_settings' echoes are on the manage_options-gated demo import flow. No low-priv path. FP.",

 # ── conditional-shipping-for-woocommerce 3.7.0 ────────────────────────
 ("conditional-shipping-for-woocommerce","options_write"): "save_settings/save_ruleset run on the woocommerce_settings_save_shipping hook (WC settings save, gated by current_user_can('manage_woocommerce') + WC's settings nonce); the class also checks current_user_can('manage_woocommerce') directly. Admin-only. FP.",
 ("conditional-shipping-for-woocommerce","content_delete"): "The ruleset delete path is guarded by check_ajax_referer('wcs-delete-ruleset') and post-type check ('wcs_ruleset') on the manage_woocommerce settings screen. FP.",

 # ── mas-woocommerce-brands 1.1.0 ──────────────────────────────────────
 ("mas-woocommerce-brands","php_object_injection"): "The plugin contains no unserialize/maybe_unserialize anywhere; the axis 'maybe_unserialize store (key=None)' is a mis-analysis. FP.",

 # ── shiftnav-responsive-mobile-menu 1.8.2 ─────────────────────────────
 ("shiftnav-responsive-mobile-menu","broken_access_control"): "shiftnav_save_menu_item_callback is nonce-only (check_ajax_referer('shiftnav-menu-item-settings')) with no explicit cap, but the nonce is localized only by the handler hooked to admin_print_styles-nav-menus.php -- i.e. it is minted only when loading nav-menus.php (Appearance > Menus), which core gates with edit_theme_options. A subscriber cannot obtain a valid session nonce, so the write is effectively edit_theme_options-only. FP.",
}

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status","")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = REASON.get(key)
        if not reason:
            skipped.append(key); continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved","ok","recorded",True) or (isinstance(r,str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter; print("NO-REASON:", Counter(skipped))
    if missing: print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()
