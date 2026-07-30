#!/usr/bin/env python3
"""Round 2026-07-30 #2 manual-FP marking. All 71 remaining candidates reviewed by
Claude (engine1). One finding (fedex en_fedex_small_wd_save_warehouse, id bd75b1ad979696a3)
was CONFIRMED dynamically and is kept as Confirmed — not touched here.
See _bulk_summary_20260730_09* narrative for per-plugin reasoning."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "small-package-quotes-fedex-edition": "engine1 manual: the ONE unauth vuln (save_warehouse_ajax, nopriv line 28) is CONFIRMED separately (id bd75b1ad979696a3). Everything else here is FP: (a) warehouse-dropship/save_warehouse.php is DEAD CODE (never require'd) so its raw-SQLi/nopriv handlers never register; (b) the live edit/delete/save_dropship/bulk handlers in wild-delivery-save.php all start with current_user_can()+wp_verify_nonce(); (c) save_warehouse_ajax SELECT is not injectable (esc_attr()+regex reject on city/state/zip/country); (d) line 29 is the authenticated-alias registration of the same confirmed handler (recorded under line 28), not a separate bug.",
    "likebtn-like-button": "engine1 manual: unauth likebtn_force_plan_sync only does update_option('likebtn_last_plan_sync_time',0) (dev-documented external trigger, no impact); XSS lines are admin settings echoes; SQLi 3203 is in the admin reports/statistics path (authenticated admin).",
    "envo-elementor-for-woocommerce": "engine1 manual: unauth etww_ajax_search reads $_POST['search'] via sanitize_text_field, term is not reflected (only used as WP_Query 's'), output is public post titles/permalinks -> intended public search; LFI template-library uses a fixed remote API URL pattern (sprintf) with sanitized id and is admin-gated.",
    "a3-portfolio": "engine1 manual: extract()/include() use WooCommerce-safe template pattern -> every caller passes a hardcoded template name and internal args array (no $_GET/$_POST), so no RCE/LFI; unserialize is maybe_unserialize() of trusted post_meta written by the same handler (no POI); XSS in admin/portfolio-content context.",
    "obituary-assistant-by-funeral-home-website-solutions": "engine1 manual: public-display echoes come from the vendor obituary API JSON (not attacker-controlled) or REQUEST_URI reflected into an attribute (browser encodes quotes -> not practically exploitable reflected XSS); LFI in obituaries.php is behind check_ajax_referer nonce.",
    "spam-master": "engine1 manual: SSRF candidates are admin status-table pages calling the vendor spam API with fixed hosts; XSS are admin controller echoes. Admin-context.",
    "eenvoudigfactureren-for-woocommerce": "engine1 manual: admin/general-settings.php echoes only literal 'checked'/'selected' from option-value conditionals (non-reflective), WooCommerce admin settings page.",
    "tool-tips-for-contact-form-7": "engine1 manual: includes/admin.php echoes are on the admin settings page (admin-context).",
    "music-player-for-easy-digital-downloads": "engine1 manual: SSRF is the admin feedback/deactivation form posting to the vendor's fixed feedback host; print at eddmp.php:931 is admin-context.",
    "synchrony-payments": "engine1 manual: place_custom_order verifies the WooCommerce 'woocommerce-process_checkout' nonce (guest-checkout obtainable BY DESIGN); order amount is taken server-side from WC()->cart and the payment token is validated by the Synchrony API -> intended guest checkout, no payment bypass evident.",
    "findex-for-indexnow": "engine1 manual: class-finedex-admin echoes are nonce-guarded admin settings output.",
    "lm-certificate-publisher": "engine1 manual: lmcp_ajax_search is the backend of the public 'lmc_certificate_search' shortcode (intended public search); returns published certificate posts, search term not reflected unescaped.",
}

FEDEX_DUP = "engine1 manual: authenticated-alias registration (line 29) of the SAME handler confirmed under the nopriv registration (line 28, id bd75b1ad979696a3). Not a separate vulnerability — recorded to avoid a duplicate confirmed record."

count = 0
with open("scripts/_unread2_list.txt", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(\S+)\s+(\S+):(\d+)\s+\[", line)
        if not m:
            print("SKIP:", line); continue
        slug, fpath, lineno = m.group(1), m.group(2), int(m.group(3))
        if slug == "small-package-quotes-fedex-edition" and fpath.endswith("wild-delivery-save.php") and lineno == 29:
            reason = FEDEX_DUP
        else:
            reason = REASONS.get(slug, "engine1 manual review: non-exploitable / false positive (see round narrative).")
        try:
            kb.mark_manual_fp(slug, fpath, lineno, reason); count += 1
        except Exception as e:
            print(f"ERR {slug} {fpath}:{lineno} -> {e}")

print(f"marked {count} candidates as manual FP")
