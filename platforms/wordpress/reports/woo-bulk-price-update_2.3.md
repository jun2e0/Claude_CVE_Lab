# Vulnerability Scan Report — `woo-bulk-price-update` v2.3

- Generated: 2026-07-24 18:25:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cde188b5f66d7f22cb1d9ab6bdc609f9cba9f12577c09c5ff02789f69cbad052`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `woo-bulk-price-update.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:techno_change_price_percentge`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wbpu_change_price_percentge_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `woo-bulk-price-update.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-bulk-price-update.php
+++ b/woo-bulk-price-update.php
@@ -75 +75 @@
+			// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_json_encode(array('results' => $return, 'count_filtered' => $search_results->found_posts, 'page' => sanitize_text_field($_REQUEST['page']), 'pagination' => array("more" => true)));
```

---

```
======================================
Round Summary

Target:          woo-bulk-price-update
Version:         2.3
Finding:         broken_access_control via authed-ajax:techno_change_price_percentge
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_techno_change_price_percentge -> wbpu_change_price_percentge_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
