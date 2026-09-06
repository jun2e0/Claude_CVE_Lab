# mVDP round 70463 — candidate log

## yith-woocommerce-product-bundles v2.29.0
- #1 [BUSINESS-LOGIC, unauth] quantity tampering: POST add-to-cart w/ hidden `yith_bundle_quantity_<id>`=N (unbounded absint) -> N units of bundled product at price 0, fixed bundle price. Stock check uses admin qty not tampered. entry: class.yith-wcpb-frontend.php:59 filter woocommerce_add_cart_item_data; sink :425/:429. NEEDS DYNAMIC (Woo + yith_bundle product). venue uncertain (biz-logic vs CIA floor).
- #2/#3 BAC authed low-impact (A-type) product-picker AJAX no cap. skip.

## astra v4.13.10 (theme)
- CLEAN. 13 recon candidates all FP. zero nopriv handlers, uniform nonce+cap. POI = theme-owned maybe_unserialize. no dynamic. no-finding.

## wp-crontrol v1.21.2
- CLEAN. RCE eval triple-gated (edit_files+nonce+HMAC integrity). no CSRF->RCE. xss FP (esc_html). no-finding.
