# Vulnerability Scan Report — `gs-woocommerce-products-slider` v3.0.5

- Generated: 2026-07-18 03:48:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e2a717b10190a8ea458a68285091c98b52086d32da84e4231ca4e26ab650f1aa`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 SQLI — `includes/shortcode-builder/builder.php:705` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/shortcode-builder/builder.php
+++ b/includes/shortcode-builder/builder.php
@@ -705 +705 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query("DELETE FROM {$wpdb->prefix}gs_woo_slider WHERE ID IN($ids)");
```

## Cross-verified false positives

### ⚫ SQLI — `includes/shortcode-builder/builder.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/shortcode-builder/builder.php
+++ b/includes/shortcode-builder/builder.php
@@ -472 +472 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $shortcode )   /* never interpolate raw */
         $shortcode = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}gs_woo_slider WHERE id = %d LIMIT 1", absint($shortcode_id)), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          gs-woocommerce-products-slider
Version:         3.0.5
Finding:         sqli via wpdb->query
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $wpdb->query("DELETE FROM {$wpdb->prefix}gs_woo_slider WHERE ID IN($ids)");
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
