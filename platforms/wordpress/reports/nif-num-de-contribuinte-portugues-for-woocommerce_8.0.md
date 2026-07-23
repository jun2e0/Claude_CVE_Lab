# Vulnerability Scan Report — `nif-num-de-contribuinte-portugues-for-woocommerce` v8.0

- Generated: 2026-07-23 08:07:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8839e0486b5af767ef000304b762929607005cf72cedb23a9f3226a88a4b86f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `webdados_invoicexpress_nag/webdados_invoicexpress_nag.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_webdados_invoicexpress_nag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax dismiss_webdados_invoicexpress_nag() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `woocommerce_nif.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocommerce_nif.php
+++ b/woocommerce_nif.php
@@ -194 +194 @@
+							// FIX: esc_html( $billing_nif )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo esc_html( $billing_nif ); ?>
```

---

```
======================================
Round Summary

Target:          nif-num-de-contribuinte-portugues-for-woocommerce
Version:         8.0
Finding:         broken_access_control via authed-ajax:dismiss_webdados_invoicexpress_nag
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_dismiss_webdados_invoicexpress_nag -> dismiss_webdados_invoicexpress_nag
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
