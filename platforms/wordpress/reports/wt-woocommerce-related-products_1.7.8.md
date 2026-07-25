# Vulnerability Scan Report — `wt-woocommerce-related-products` v1.7.8

- Generated: 2026-07-25 12:29:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e06031f5d0e29d66548d0ebd23978221d7a015cbf257f7ab10d55f618adb35b3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/banners/class-wbte-ema-banner.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_ema_banner_analytics_page_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wbte_ema_banner_analytics_page_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-wt-relatedproducts-uninstall-feedback.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wt-relatedproducts-uninstall-feedback.php
+++ b/includes/class-wt-relatedproducts-uninstall-feedback.php
@@ -273 +273 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://feedback.webtoffee.com/wp-json/relatedproducts/v1/uninstall', array(
```

---

```
======================================
Round Summary

Target:          wt-woocommerce-related-products
Version:         1.7.8
Finding:         broken_access_control via authed-ajax:wbte_ema_banner_analytics_page_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_wbte_ema_banner_analytics_page_dismiss -> wbte_ema_banner_analytics_page
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
