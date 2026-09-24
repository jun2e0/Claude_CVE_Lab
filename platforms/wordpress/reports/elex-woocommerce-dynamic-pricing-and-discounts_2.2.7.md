# Vulnerability Scan Report — `elex-woocommerce-dynamic-pricing-and-discounts` v2.2.7

- Generated: 2026-09-24 22:23:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c37b0167ae943771d132b1ed5ef20a0848a78a0a5d0acd752653fff8d6ead22a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/ui/view/discount-rules/popup/category-rules.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -144 +144 @@
+												// FIX: esc_html( $cat )   /* or esc_attr / wp_kses_post depending on context */
 												echo '<option value="' . esc_attr($cat->term_id) . '"' . selected(in_array($cat->term_id, $category_ids), true, false) . '>' . esc_html($cat->name) . '</option>';
```

### 🟠 XSS — `admin/ui/view/discount-rules/popup/product-rules.php:219` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -219 +219 @@
+													// FIX: esc_html( $cat )   /* or esc_attr / wp_kses_post depending on context */
 													echo '<option value="' . esc_attr($cat->term_id) . '"' . selected($cat->term_id == $category_ids, true, false) . '>' . esc_html($cat->name) . '</option>';
```

### 🟡 LFI — `admin/ui/display/discount-rules.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/ui/display/discount-rules.php
+++ b/admin/ui/display/discount-rules.php
@@ -83 +83 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include_once  $path ;
```

### 🟡 LFI — `admin/ui/display/discount-rules.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/ui/display/discount-rules.php
+++ b/admin/ui/display/discount-rules.php
@@ -96 +96 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include_once  $path ;
```

### 🟡 LFI — `admin/ui/display/discount-rules.php:117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/ui/display/discount-rules.php
+++ b/admin/ui/display/discount-rules.php
@@ -117 +117 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include_once  $path ;
```

### 🟢 HEADER_INJECTION — `admin/elex-exporter.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/elex-exporter.php
+++ b/admin/elex-exporter.php
@@ -45 +45 @@
+// FIX: strip CR/LF and sanitize before header( $file_rule )
 header('Content-Disposition: attachment; filename=' . $file_rule . '-export-' . date('d-M-Y') . '.json');
```

### 🟢 HEADER_INJECTION — `admin/elex-exporter.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/elex-exporter.php
+++ b/admin/elex-exporter.php
@@ -75 +75 @@
+// FIX: strip CR/LF and sanitize before header( $file_rule )
 header('Content-Disposition: attachment; filename=' . $file_rule . '-export-' . date('d-M-Y') . '.csv');
```

### 🔵 LFI — `admin/elex-importer.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/elex-importer.php
+++ b/admin/elex-importer.php
@@ -36 +36 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data   =file_get_contents($import_file);
```

### 🔵 LFI — `admin/elex-importer.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/elex-importer.php
+++ b/admin/elex-importer.php
@@ -38 +38 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				if ( ( $handle = fopen( $import_file, 'r' ) ) !== false ) {
```

### 🔵 LFI — `admin/elex-importer.php:121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/elex-importer.php
+++ b/admin/elex-importer.php
@@ -121 +121 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = (array) json_decode(file_get_contents($import_file), true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/elex-admin-actions-function.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_rules_arrangement`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_dp_update_rules_arrangement() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/ui/view/discount-rules/popup/category-rules.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -123 +123 @@
+										// FIX: esc_html( $_REQUEST['offer_name'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['offer_name']) ? esc_attr($_REQUEST['offer_name']) : ''; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/category-rules.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -182 +182 @@
+										// FIX: esc_html( $_REQUEST['min'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['min']) ? esc_attr($_REQUEST['min']) : '1'; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/category-rules.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -197 +197 @@
+										// FIX: esc_html( $_REQUEST['max'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['max']) ? esc_attr($_REQUEST['max']) : ''; ?>">
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/category-rules.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -238 +238 @@
+											// FIX: esc_html( $_REQUEST['value'] )   /* or esc_attr / wp_kses_post depending on context */
 											value="<?php echo !empty($_REQUEST['value']) ? esc_attr($_REQUEST['value']) : ''; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/category-rules.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/category-rules.php
+++ b/admin/ui/view/discount-rules/popup/category-rules.php
@@ -379 +379 @@
+						// FIX: esc_html( $_REQUEST['edit'] )   /* or esc_attr / wp_kses_post depending on context */
 						<button type="submit" name="update" id="update" value="<?php echo esc_attr(!empty($_REQUEST['edit']) ? $_REQUEST['edit'] : ''); ?>" class="btn btn-primary w-100">
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -134 +134 @@
+										// FIX: esc_html( $_REQUEST['offer_name'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['offer_name']) ? esc_attr($_REQUEST['offer_name']) : ''; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -150 +150 @@
+											// FIX: esc_html( $_REQUEST['rule_on'] )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="products" <?php echo ( !empty($_REQUEST['rule_on']) && ( $_REQUEST['rule_on'] == 'products' ) ) ? 'selected' : ''; ?>><?php esc_html_e('Selected Products', 'eh-dynamic-pricing-discounts'); ?></option>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -151 +151 @@
+											// FIX: esc_html( $_REQUEST['rule_on'] )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="categories" <?php echo ( !empty($_REQUEST['rule_on']) && ( $_REQUEST['rule_on'] == 'categories' ) ) ? 'selected' : ''; ?>><?php esc_html_e('All Products in Category', 'eh-dynamic-pricing-discounts'); ?></option>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -152 +152 @@
+											// FIX: esc_html( $_REQUEST['rule_on'] )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="cart" <?php echo ( !empty($_REQUEST['rule_on']) && ( $_REQUEST['rule_on'] == 'cart' ) ) ? 'selected' : ''; ?>><?php esc_html_e('All Products in Cart', 'eh-dynamic-pricing-discounts'); ?></option>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -259 +259 @@
+										// FIX: esc_html( $_REQUEST['min'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['min']) ? esc_attr($_REQUEST['min']) : '1'; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -274 +274 @@
+										// FIX: esc_html( $_REQUEST['max'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo !empty($_REQUEST['max']) ? esc_attr($_REQUEST['max']) : ''; ?>">
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -315 +315 @@
+											// FIX: esc_html( $_REQUEST['value'] )   /* or esc_attr / wp_kses_post depending on context */
 											value="<?php echo !empty($_REQUEST['value']) ? esc_attr($_REQUEST['value']) : ''; ?>" required>
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -376 +376 @@
+									// FIX: esc_html( $_REQUEST['from_date'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr(!empty($_REQUEST['from_date']) ? $_REQUEST['from_date'] : ''); ?>">
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -389 +389 @@
+										// FIX: esc_html( $_REQUEST['to_date'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr(!empty($_REQUEST['to_date']) ? $_REQUEST['to_date'] : ''); ?>">
```

### ⚫ XSS — `admin/ui/view/discount-rules/popup/product-rules.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/view/discount-rules/popup/product-rules.php
+++ b/admin/ui/view/discount-rules/popup/product-rules.php
@@ -480 +480 @@
+						// FIX: esc_html( $_REQUEST['edit'] )   /* or esc_attr / wp_kses_post depending on context */
 						<button type="submit" name="update" id="update" value="<?php echo esc_attr(!empty($_REQUEST['edit']) ? $_REQUEST['edit'] : ''); ?>" class="btn btn-primary w-100">
```

---

```
======================================
Round Summary

Target:          elex-woocommerce-dynamic-pricing-and-discounts
Version:         2.2.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 15
Root Cause:      echo '<option value="' . esc_attr($cat->term_id) . '"' . selected(in_array($cat-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
