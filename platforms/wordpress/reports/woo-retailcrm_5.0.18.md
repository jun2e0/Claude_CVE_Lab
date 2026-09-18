# Vulnerability Scan Report — `woo-retailcrm` v5.0.18

- Generated: 2026-09-18 00:29:09Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b89a802d1474bc1ff6c4eaf221c86d2f916e3d61ad68e07823c425d7f97a8c50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `include/class-wc-retailcrm-base.php:1809` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=retailcrm_client_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `include/abstracts/class-wc-retailcrm-abstracts-settings.php:942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/abstracts/class-wc-retailcrm-abstracts-settings.php
+++ b/include/abstracts/class-wc-retailcrm-abstracts-settings.php
@@ -942 +942 @@
+                                        // FIX: esc_html( $storeCode )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr($storeCode); ?>" <?php selected($mapping[$rateId] ?? '', $storeCode); ?>>
```

---

```
======================================
Round Summary

Target:          woo-retailcrm
Version:         5.0.18
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_option('retailcrm_client_id', $client_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
