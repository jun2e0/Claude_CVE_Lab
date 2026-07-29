# Vulnerability Scan Report — `woo-tabbed-category-product-listing` v2.7.3

- Generated: 2026-07-29 06:50:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd04bb93507b7d0259dc74189e72d8e16a75b2863c7313441cc618d54ea6fcb6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `woo-tabbed-category-product-listing.php:697` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/woo-tabbed-category-product-listing.php
+++ b/woo-tabbed-category-product-listing.php
@@ -697 +697 @@
+// FIX: json_decode($product_categories) OR unserialize($product_categories, ['allowed_classes' => false])
 $product_categories = unserialize(get_option('selected_categories'));
```

### ⚪ DESERIALIZE — `woo-tabbed-category-product-listing.php:93` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/woo-tabbed-category-product-listing.php
+++ b/woo-tabbed-category-product-listing.php
@@ -93 +93 @@
+                        // FIX: json_decode($selected_categories) OR unserialize($selected_categories, ['allowed_classes' => false])
                         <?php $selected_categories = unserialize(get_option('selected_categories')); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-tabbed-category-product-listing
Version:         2.7.3
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $product_categories = unserialize(get_option('selected_categories'));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
