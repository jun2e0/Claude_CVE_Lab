#!/usr/bin/env python3
"""Close deep-series batch-2 round 3 (band 10k-100k, seed 30023).

Zero submittable / zero dynamically-confirmed. Two deep/dynamic outcomes:
- wordpress-database-reset 3.25: the historical unauth/low-priv DB-reset CVEs
  (CVE-2020-7048/7047) are PATCHED -- reset now requires current_user_can('administrator')
  + wp_verify_nonce('reset_nounce') (class-db-resetter.php:27, class-db-reset-admin.php:131).
- dethemekit-for-elementor 2.1.10 'ecsload': statically looked like an unauth arbitrary
  Elementor-document render (wp_ajax_nopriv, nonce commented out, attacker-controlled
  post_id/theme_id). DYNAMICALLY tested in the lab (Elementor + a draft AND a published
  Elementor post): the handler is reachable (HTTP 200 vs 400 for an unknown action) but
  print_elements_with_wrapper returns EMPTY output in the admin-ajax context, and the
  content WP_Query is post_status='publish'-forced -- no private/draft content is disclosed.
  Recorded as not-confirmed; the commented-out nonce + attacker-controlled WP_Query is a
  hardening/CSRF concern, not a demonstrated disclosure.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_b2r3.txt").read().split())

R = {
 ("dethemekit-for-elementor","broken_access_control"): "ecsload (wp_ajax_nopriv, nonce commented out) reaches get_document_data with attacker-controlled post_id/theme_id/query, but DYNAMIC lab testing (draft AND published Elementor posts) returned EMPTY output -- print_elements_with_wrapper produces nothing in the admin-ajax context and the content WP_Query is post_status='publish'-forced (line 425), so no private/draft content is disclosed. pa_get_posts (nopriv) is check_ajax_referer('pa-blog-widget-nonce')-gated and renders only published blog posts; the save-settings handlers are nonce-gated; pa_dismiss_admin_notice is an authed A-type notice dismiss. No demonstrated low-priv reach to a sensitive sink (commented-out nonce is a hardening/CSRF note). FP/not-confirmed.",
 ("dethemekit-for-elementor","xss"): "The flagged echoes are Elementor widget/settings renders and admin-notice output; values are admin/editor Elementor config, and the ecsload response is esc_html'd (and empty in practice). No low-priv/unauth stored XSS. FP.",

 ("flexible-product-fields","broken_access_control"): "hide_admin_notice is wp_ajax_fpf_close_<notice_name> (authed, no nopriv) and only writes the FIXED per-notice 'hidden' flag (option name derived from the registered notice name, not the request) with a boolean is_permanently. The axis 'arbitrary option NAME' is a mis-read; A-type notice dismiss, trivial impact. FP.",

 ("host-analyticsjs-local","options_write"): "class-caos.php:460 update_option is guarded by capability + nonce (admin CAOS settings screen), per cross-verify. FP.",

 ("smartsupp-live-chat","php_object_injection"): "Option/settings round-trip of the plugin's own Smartsupp key/config (no unserialize of attacker input). FP.",
 ("smartsupp-live-chat","xss"): "public/class-smartsupp.php:179 emits the admin-configured Smartsupp key/snippet on the front end; written only on the manage_options settings screen. Admin self-XSS, no low-priv write path. FP.",

 ("woocommerce-colors","xss"): "class-wc-colors-customizer.php:190 emits admin-set Customizer color values into front-end CSS; written via the Customizer (manage_options / edit_theme_options). Admin self-XSS at most. FP.",
}

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS: continue
        if str(e.get("status","")).lower() != "candidate": continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = R.get(key)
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
