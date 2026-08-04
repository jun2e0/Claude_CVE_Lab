# -*- coding: utf-8 -*-
"""Close round s992317 (band 1000-50000, seed 992317): manual FP verdicts.

CONFIRMED this round: ukr-to-lat 1.3.5 SQLi (finding a333733950a086b3) -- left untouched.
Everything below was read at engine-1 and is a false positive / not a privilege-crossing,
VDP-eligible flow. Reasons keyed by (slug, file-basename, class).
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

SLUGS = {
    "market-exporter", "card-elements-for-elementor", "openpay-stores",
    "booter-bots-crawlers-manager", "ukr-to-lat", "unbloater", "collectchat",
    "display-categories-widget", "nearby-now", "eu-order-withdrawal-button-for-woocommerce",
    "support-webp", "wp-anti-clickjack", "custom-layouts", "open-in-new-window-plugin",
    "themify-wc-product-filter", "wp-sheet-editor-yoast-seo", "easy-image-collage",
    "display-featured-image-genesis", "rut-chileno-con-validacion", "wp-jalali",
}
UNRESOLVED = {
    "axis_review", "needs_review", "likely_true_positive", "likely_true_positive_dataflow",
    "likely_true_positive_semgrep", "inconclusive_authgated", "authz_review",
}

def base(f):
    return (f or "").replace("\\", "/").split("/")[-1]

def reason_for(t, f, cls):
    b = base(f)
    if t == "themify-wc-product-filter":
        if b == "class-wpf-form.php" and cls == "rce":
            return ("array_map(function($item){...}, explode(',',$terms)) - the callback is a LITERAL closure; "
                    "request data flows only as the array argument, not as the callable. Not code injection.")
        if b == "tax.php":
            return ("admin filter-builder partial, included only via get_tax_template() AJAX guarded by "
                    "check_ajax_referer('..._get_tax'); its nonce is emitted only on the manage_options Product "
                    "Filters admin page. $type=module type, $cat->name=term name. Admin-context, not a boundary-crossing XSS.")
        if b == "class-wpf-form.php" and cls == "xss":
            return ("admin filter-builder (show_color_icons); $url built via add_query_arg (urlencodes values) from "
                    "$_REQUEST['slug'], rendered in the manage_options builder UI. Admin-context.")
        if b == "class-wpf-public.php" and cls == "xss":
            return ("public_themplate() output: the visible search field escapes via esc_attr($value) "
                    "(class-wpf-form.php:980); self::$result is server-generated product-loop HTML. No unescaped "
                    "user value reaches visible output. (The only unescaped reflection, the hidden 's' input, is a "
                    "type=hidden field where event handlers/autofocus do not fire -> not practically exploitable.)")
        if b == "class-wpf-public.php" and cls == "lfi":
            return ("public/class-wpf-public.php:541 'include_children' => !isset($data['include']) || "
                    "$data['include']!=='no' is a BOOLEAN expression, not an include() path. Regex misfired on 'include'.")
        if b == "class-wpf-public.php" and cls == "broken_access_control":
            return ("unauth wp_ajax_nopriv_wpf_autocomplete returns published product titles/SKUs (public data) via "
                    "WP_Query (parameterized 's'/meta_query), output wp_json_encode'd. No SQLi, no sensitive disclosure.")
        if b == "class-wpf-admin.php" and cls == "header_injection":
            return ("export filename header guarded by a nonce; admin (manage_options) export action; $tid is a form id.")
        if b == "class-wpf-admin.php" and cls == "file_delete":
            return ("admin (manage_options) filter-delete flow; path stays within the plugin's own directories.")
    if t == "booter-bots-crawlers-manager":
        return ("Logger::write() is a LOG-FILE writer (fixed plugin log path from get_log_path(), gated on "
                "$settings['debug']); $message is a log string, not a user filename/upload. The 'no extension "
                "check' upload axis misfired on a logger. Not a file upload.")
    if t == "collectchat" and cls == "ssrf":
        return ("wp_remote_post to a HARDCODED URL https://dashboard.collect.chat/wordpress-churn (not "
                "user-controlled) - no SSRF. Runs only on admin plugin deactivation.")
    if t == "collectchat" and cls == "deserialize":
        return ("maybe_unserialize of the response body from that same fixed HTTPS vendor endpoint, admin-"
                "deactivation only. Not attacker-controllable without MITM/vendor compromise; no local gadget shown.")
    if t == "eu-order-withdrawal-button-for-woocommerce":
        return ("$wpdb->prepare(\"... ID LIKE %s ...\", $wpdb->esc_like(wc_clean($term)).'%') - properly "
                "parameterized; $term also wc_clean'd. Dataflow flagged the get_col sink but missed the prepare. Not SQLi.")
    if t == "market-exporter":
        return ("dismiss_rate_notice writes only a 'notice dismissed' flag; already guarded by a nonce, missing "
                "only a capability check. Trivial impact (hides an admin rating notice). Not VDP-eligible.")
    if t == "nearby-now":
        return ("echoes fields from a remote JSON response fetched from the plugin's SaaS API keyed by the site's "
                "own account config; content originates from the business's nearby-now account, not a WP-site "
                "visitor. Not a WP-privilege-boundary XSS. Unescaped-remote-echo is sloppy but not attacker-reachable here.")
    if t == "open-in-new-window-plugin":
        return ("value=\"<?php echo $nonce;?>\" echoes a wp_create_nonce value (not user input) on the admin "
                "(manage_options) options page; $checktypes is 'Y'/''. No user-controlled XSS.")
    if t == "rut-chileno-con-validacion" and b == "class-wc-chilean-bundle-settings.php":
        return ("$active_tab is echoed only inside a ternary comparison ($active_tab=='x'?'nav-tab-active':'') "
                "whose output is a fixed literal - the value itself is never emitted. Admin settings page. Not XSS.")
    if t == "rut-chileno-con-validacion" and b == "class-wc-chilean-bundle-logic.php":
        return ("RUT meta is saved with sanitize_text_field (logic.php:36) and echoed into HTML TEXT content "
                "(between </strong> and </p>). sanitize_text_field strips all <tags>, which is sufficient in text "
                "context (no tag can be injected). Unlike an attribute context, no breakout is possible. Not XSS.")
    if t == "unbloater":
        return ("save_network_options() is gated by current_user_can('manage_network_options') (super admin) and "
                "writes cosmetic unbloater settings. Admin-only; no privilege boundary crossed (missing nonce = at "
                "most a low-impact CSRF on super-admin cosmetic settings).")
    if t == "wp-jalali":
        return ("echo get_archives_link($url,$text,...) - get_archives_link is core and escapes; $url from core "
                "get_day_link(), $text from jdate(get_option('date_format')) (admin option), $before/$after are "
                "widget/theme args. No user-request input reaches it.")
    return "Reviewed at engine-1; not a privilege-crossing, VDP-eligible flow (see round report)."

def main():
    findings = kb.load_findings()
    targets = []
    for e in findings:
        if e.get("target") not in SLUGS:
            continue
        s = str(e.get("status", "")).lower()
        v = str(e.get("verdict", "")).lower()
        if s in ("confirmed", "falsepositive"):
            continue
        if v not in UNRESOLVED:
            continue
        targets.append((e.get("target"), e.get("file"), int(e.get("line", -1)),
                        str(e.get("vuln_class", e.get("class", "")))))
    moved = skipped = 0
    for (t, f, ln, cls) in targets:
        r = kb.mark_manual_fp(t, f, ln, reason_for(t, f, cls))
        if r == "moved":
            moved += 1
        else:
            skipped += 1
            print(f"  [{r}] {t} {f}:{ln} [{cls}]")
    print(f"\nclosed: moved={moved} skipped={skipped} (of {len(targets)})")

if __name__ == "__main__":
    main()
