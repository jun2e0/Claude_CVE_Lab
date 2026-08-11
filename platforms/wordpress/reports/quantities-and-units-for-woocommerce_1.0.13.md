# Vulnerability Scan Report — `quantities-and-units-for-woocommerce` v1.0.13

- Generated: 2026-08-11 05:21:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c5f44f01222913fa5d75f9100a4d6d50aa0b447ed1e1c332d37a03e83394e20e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 9 |

## Findings (candidates / confirmed)

### 🟠 XSS — `quantites-and-units.php:301` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/quantites-and-units.php
+++ b/quantites-and-units.php
@@ -301 +301 @@
+			       // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			       echo site_url() . $_SERVER['REQUEST_URI'];
```

### 🟢 RCE — `includes/class-wcqu-actions.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-actions.php
+++ b/includes/class-wcqu-actions.php
@@ -32 +32 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $settings ) + allowlist
 extract( $settings );
```

### 🟢 RCE — `includes/class-wcqu-actions.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-actions.php
+++ b/includes/class-wcqu-actions.php
@@ -76 +76 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $settings ) + allowlist
 extract( $settings );
```

### 🟢 OPTIONS_WRITE — `includes/class-wcqu-advanced-rules.php:161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-advanced-rules.php
+++ b/includes/class-wcqu-advanced-rules.php
@@ -161 +161 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( 'ipq_options', $settings );
```

### 🟢 RCE — `includes/class-wcqu-advanced-rules.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-advanced-rules.php
+++ b/includes/class-wcqu-advanced-rules.php
@@ -176 +176 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $options ) + allowlist
 extract($options);
```

### 🟢 XSS — `includes/class-wcqu-post-type.php:101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -101 +101 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, '_priority', true );
```

### 🟢 XSS — `includes/class-wcqu-post-type.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -105 +105 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, '_min', true );
```

### 🟢 XSS — `includes/class-wcqu-post-type.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -109 +109 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, '_max', true );
```

### 🟢 XSS — `includes/class-wcqu-post-type.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -113 +113 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $id, '_step', true );
```

### 🟢 XSS — `includes/class-wcqu-post-type.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -215 +215 @@
+// FIX: esc_html( $priority )   /* or esc_attr / wp_kses_post depending on context */
 <input type="number" name="priority" id="priority" value="<?php echo $priority ?>" />
```

### 🟢 OPTIONS_WRITE — `quantites-and-units.php:115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/quantites-and-units.php
+++ b/quantites-and-units.php
@@ -115 +115 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ipq_options', $options );
```

### 🔵 XSS — `includes/class-wcqu-post-type.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -200 +200 @@
+				// FIX: esc_html( $min )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="min" id="min" value="<?php echo $min ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-post-type.php:203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -203 +203 @@
+				// FIX: esc_html( $max )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="max" id="max" value="<?php echo $max ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-post-type.php:206` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -206 +206 @@
+				// FIX: esc_html( $min_oos )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="min_oos" value="<?php echo $min_oos ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-post-type.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-post-type.php
+++ b/includes/class-wcqu-post-type.php
@@ -209 +209 @@
+				// FIX: esc_html( $max_oos )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="max_oos" value="<?php echo $max_oos ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-product-meta-box.php:193` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-product-meta-box.php
+++ b/includes/class-wcqu-product-meta-box.php
@@ -193 +193 @@
+				// FIX: esc_html( $step )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="_wpbo_step" value="<?php echo $step; ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-product-meta-box.php:196` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-product-meta-box.php
+++ b/includes/class-wcqu-product-meta-box.php
@@ -196 +196 @@
+				// FIX: esc_html( $min )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="_wpbo_minimum" value="<?php echo $min; ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-product-meta-box.php:199` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-product-meta-box.php
+++ b/includes/class-wcqu-product-meta-box.php
@@ -199 +199 @@
+				// FIX: esc_html( $max )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="_wpbo_maximum" value="<?php echo $max; ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-product-meta-box.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-product-meta-box.php
+++ b/includes/class-wcqu-product-meta-box.php
@@ -202 +202 @@
+				// FIX: esc_html( $min_oos )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="_wpbo_minimum_oos" value="<?php echo $min_oos ?>" step="any" />
```

### 🔵 XSS — `includes/class-wcqu-product-meta-box.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcqu-product-meta-box.php
+++ b/includes/class-wcqu-product-meta-box.php
@@ -205 +205 @@
+				// FIX: esc_html( $max_oos )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="_wpbo_maximum_oos" value="<?php echo $max_oos ?>" step="any" />
```

---

```
======================================
Round Summary

Target:          quantities-and-units-for-woocommerce
Version:         1.0.13
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 0
Root Cause:      echo site_url() . $_SERVER['REQUEST_URI'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
