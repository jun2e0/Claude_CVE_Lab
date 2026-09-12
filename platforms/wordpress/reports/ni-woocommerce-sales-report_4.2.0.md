# Vulnerability Scan Report — `ni-woocommerce-sales-report` v4.2.0

- Generated: 2026-09-12 09:14:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a0b8a27393ff53cfc44f56449dce145ad38c908a1593249358662836526818f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `include/ni-top-product-report.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/ni-top-product-report.php
+++ b/include/ni-top-product-report.php
@@ -26 +26 @@
+    // FIX: esc_html( $product_type )   /* or esc_attr / wp_kses_post depending on context */
     if ($product_type == $key) echo 'nav-tab-active';
```

## Cross-verified false positives

### ⚫ XSS — `include/ni-analytical-sales-report.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-analytical-sales-report.php
+++ b/include/ni-analytical-sales-report.php
@@ -57 +57 @@
-									<input type="hidden" name="page" id="page" value="<?php echo esc_attr(isset($_REQUEST["page"]) ? $_REQUEST["page"] : ''); ?>" />	
+									// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
+									<input type="hidden" name="page" id="page" value="<?php echo esc_attr(isset($_REQUEST["page"]) ? $_REQUEST["page"] : ''); ?>" />
```

### ⚫ XSS — `include/ni-category-report.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-category-report.php
+++ b/include/ni-category-report.php
@@ -57 +57 @@
+									// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr(isset($_REQUEST["page"]) ? $_REQUEST["page"] : ''); ?>" />
```

### ⚫ XSS — `include/ni-monthly-sales-report.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-monthly-sales-report.php
+++ b/include/ni-monthly-sales-report.php
@@ -84 +84 @@
+										// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr(isset($_REQUEST["page"]) ? $_REQUEST["page"] : ''); ?>" />
```

### ⚫ XSS — `include/ni-order-status-report.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-order-status-report.php
+++ b/include/ni-order-status-report.php
@@ -52 +52 @@
-                 				<input type="hidden" name="page" id="page" value="<?php echo esc_attr( isset($_REQUEST["page"]) ? $_REQUEST["page"] : '' ); ?>" />		
+                 				// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
+                 				<input type="hidden" name="page" id="page" value="<?php echo esc_attr( isset($_REQUEST["page"]) ? $_REQUEST["page"] : '' ); ?>" />
```

### ⚫ XSS — `include/ni-summary-report.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-summary-report.php
+++ b/include/ni-summary-report.php
@@ -63 +63 @@
+									// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr(isset($_REQUEST["page"]) ? $_REQUEST["page"] : ''); ?>" />
```

### ⚫ XSS — `include/ni-top-product-report.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/ni-top-product-report.php
+++ b/include/ni-top-product-report.php
@@ -25 +25 @@
+    // FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
     echo '<a href="' . esc_url(admin_url('admin.php?page=' . $page . '&top_product=' . urlencode($key))) . '" class="nav-tab ';
```

### ⚫ XSS — `include/order-item.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/order-item.php
+++ b/include/order-item.php
@@ -114 +114 @@
-                 				<input type="hidden" name="page" id="page" value="<?php echo esc_attr( isset($_REQUEST["page"]) ? $_REQUEST["page"] : '' ); ?>" />		
+                 				// FIX: esc_html( $_REQUEST["page"] )   /* or esc_attr / wp_kses_post depending on context */
+                 				<input type="hidden" name="page" id="page" value="<?php echo esc_attr( isset($_REQUEST["page"]) ? $_REQUEST["page"] : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          ni-woocommerce-sales-report
Version:         4.2.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 7
Root Cause:      if ($product_type == $key) echo 'nav-tab-active';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
