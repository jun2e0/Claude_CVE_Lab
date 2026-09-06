# mVDP round 70463 — candidate log

## yith-woocommerce-product-bundles v2.29.0
- #1 [BUSINESS-LOGIC, unauth] quantity tampering: POST add-to-cart w/ hidden `yith_bundle_quantity_<id>`=N (unbounded absint) -> N units of bundled product at price 0, fixed bundle price. Stock check uses admin qty not tampered. entry: class.yith-wcpb-frontend.php:59 filter woocommerce_add_cart_item_data; sink :425/:429. NEEDS DYNAMIC (Woo + yith_bundle product). venue uncertain (biz-logic vs CIA floor).
- #2/#3 BAC authed low-impact (A-type) product-picker AJAX no cap. skip.

## astra v4.13.10 (theme)
- CLEAN. 13 recon candidates all FP. zero nopriv handlers, uniform nonce+cap. POI = theme-owned maybe_unserialize. no dynamic. no-finding.

## wp-crontrol v1.21.2
- CLEAN. RCE eval triple-gated (edit_files+nonce+HMAC integrity). no CSRF->RCE. xss FP (esc_html). no-finding.

## revisionary v4.0.2 *** CONFIRMED ***
- BAC/IDOR: subscriber -> arbitrary post/revision content disclosure via wp_ajax get-revision-diffs (admin/history_rvy.php:427 actAjaxRevisionDiffs). read_post checked only on post_id(attacker public post); else-branch iterates $_REQUEST[compare][] -> getRevisionUIDiff($post,$from,$to) does get_post($to) with NO cap check -> renders title/content/excerpt via wp_text_diff. No nonce (CSRF-able).
- DYNAMIC PROVED: user71 subscriber leaked private post268 title+content. payload action=get-revision-diffs&post_id=269&revision=269&compare[]=0:268. status200 success:true.
- fields limited to post_title/content/excerpt (wp_post_revision_fields). ceiling=confidentiality of ALL posts regardless status/author.
- privesc branch properly gated (approve/publish/submit/restore cap+nonce; rvy_apply_revision preserves author/status/type). NO privesc.
- TODO: CVE dup-check (Patchstack/Wordfence/WPScan/NVD), venue.py, PoC, chaining gate conclusion.

### STATUS 
- CONFIRMED: revisionary 4.0.2 IDOR (id 9be19284016237c4). KB=Confirmed, chain+CVE-DD recorded (incomplete_fix of CVE-2024-11154). PoC pkg poc/wp_revisionary_4.0.2_idor lint-clean. venue: PS+mVDP+WPScan IN, WF out(installs).
- lab cleaned to baseline (revisionary removed, 0 active).
- re-running 5 subagents: wc-product-table-lite, mail-mint, a4-barcode, evergreen, table-for-divi.
- reconciliation TODO: UNREAD candidates -> mark_manual_fp per subagent dispositions after all reviews in.

## table-for-divi v1.4.0
- CANDIDATE (not confirmed): Contributor+ Stored XSS via TFDT_Module_Row render() 7 unescaped fields; et_sanitized_previously=Divi no-op. DYNAMIC BLOCKED (no Divi premium in lab). privilege boundary unverified -> no PoC/submit.
- Candidate2 CSRF tfdt_dismiss_review_notification: fixed value dismissed, below CIA floor. hardening note only.

## a4-barcode-generator v4.0.1
- CLEAN. getPostIdByField SQLi DISPROVEN (prepare/WP_Query). no nopriv, all authed nonce+cap+prepared. type-A BAC subscriber profile-create below floor. no-finding.

## evergreen-content-poster v1.4.8
- #1 CANDIDATE: CSRF -> Buffer OAuth token overwrite. run() bootstrap (class-evergreen_content_poster.php:396/400) reads $_REQUEST[ba_response] on EVERY request (unhooked bootstrap :556), save_token no-nonce; save_token gated manage_options -> admin-targeted CSRF -> integration hijack/DoS. CSRF primitive dynamically confirmable (admin GET ?ba_response=X -> ecp_buffer_token=X). takeover impact needs Buffer infra (cannot fully lab-prove).
- #2 CSRF forced disconnect (low). #3 unauth option write twitter_connector.php:75 (preconditioned Buffer+Twitter connected, not echoed, low).
- SSRF/SQLi/XSS/RCE/POI/upload/privesc: read, none (outbound hosts hardcoded).

## wc-product-table-lite v5.6.7
- unauth_critical wcpt_ajax REFUTED (bounded: []<> stripped + shortcode_parse_atts consumes quotes).
- #1 wcpt_get_terms/wcpt_get_attribute_terms (main.php:5459/8191) subscriber+ NO nonce/cap -> taxonomy enumeration. LOW (enumeration, below mVDP CIA floor).
- #2 save_global_settings missing cap but nonce-gated (subscriber cannot get wcpt nonce). #4 search.php SQL admin-config only. #5 stored XSS needs shop_manager meta write. SSRF/LFI/options-write=FP.
- no submittable finding.
