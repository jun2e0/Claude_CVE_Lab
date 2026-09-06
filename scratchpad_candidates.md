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

## mail-mint v1.31.1
- unauth contact-token IDOR (md5 email) ALREADY PATCHED in tree (ships 1.31.2 fix code; is_legacy_link_token rejects). dup/patched.
- #1 ConnectorController unauth dynamic dispatch (ConnectorRoute.php:60 __return_true) design flaw but benign today (LearnDash get() public courses only). hardening.
- FormPreview.php:297 reflected CSS-context only (wp_strip_all_tags, no JS). HomeScreen banner dismiss negligible. axis candidates all FP. CSV import no-ext-check but admin-gated.
- no submittable finding.

### YITH STATUS
- CONFIRMED: yith-woocommerce-product-bundles 2.29.0 unauth quantity tampering (id 8d8735b0937849fe).
- KB=Confirmed, chain attempted (ceiling at cart qty, no escalation), CVE dup-check=not_duplicate.
- PoC pkg poc/wp_yith-woocommerce-product-bundles_2.29.0_unauth-quantity-tampering lint-clean (0 errors).
- venue: WPScan IN only. Patchstack OUT (price-manipulation = mVDP-only, CIA floor). Wordfence OUT (biz-logic + installs).

### ROUND SUMMARY
- revisionary 4.0.2 IDOR: CONFIRMED (subscriber+ arbitrary post content disclosure). venue: PS+mVDP+WPScan IN, WF OUT.
- yith-woocommerce-product-bundles 2.29.0: CONFIRMED (unauth quantity tampering). venue: WPScan only.
- table-for-divi 1.4.0: CANDIDATE (contributor+ stored XSS, Divi dependency blocks dynamic). no PoC.
- evergreen-content-poster 1.4.8: CANDIDATE (CSRF -> Buffer OAuth token overwrite, low priority). no PoC.
- remaining 6 targets: no submittable finding (astra, wp-crontrol, a4-barcode, wc-product-table-lite, mail-mint, revisionary covered above).
