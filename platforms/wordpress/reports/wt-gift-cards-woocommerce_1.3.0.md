# Vulnerability Scan Report — `wt-gift-cards-woocommerce` v1.3.0

- Generated: 2026-07-28 08:21:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `733ad6429c96d64b7bf8ddaf3c6bb591dc607dbe3ce679be0ef0a105979904ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/gc_pro_banner/class-wbte-gc-ema-banner.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_gc_dismiss_ema_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wt_gc_dismiss_ema_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-wbte-uninstall-feedback.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wbte-uninstall-feedback.php
+++ b/includes/class-wbte-uninstall-feedback.php
@@ -287 +287 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://feedback.webtoffee.com/wp-json/wbtegiftcards/v1/uninstall', array(
```

---

```
======================================
Round Summary

Target:          wt-gift-cards-woocommerce
Version:         1.3.0
Finding:         broken_access_control via authed-ajax:wt_gc_dismiss_ema_banner
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_wt_gc_dismiss_ema_banner -> wt_gc_dismiss_ema_banner()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
