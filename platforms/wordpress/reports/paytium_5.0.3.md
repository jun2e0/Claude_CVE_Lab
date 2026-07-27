# Vulnerability Scan Report — `paytium` v5.0.3

- Generated: 2026-07-27 07:16:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d41e67142eb4794d846848ff4f42442415ef8dd1e115dd056c41516192109c0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `includes/misc-functions.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/misc-functions.php
+++ b/includes/misc-functions.php
@@ -87 +87 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite( $fh, $text );
```

### 🟢 XSS — `includes/webhook-url-functions.php:512` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $mollie)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/webhook-url-functions.php
+++ b/includes/webhook-url-functions.php
@@ -512 +512 @@
+// FIX: esc_html( $mollie )   /* or esc_attr / wp_kses_post depending on context */
 paytium_logger(print_r($mollie->amountRefunded->value,true), __FILE__,__LINE__);
```

### ⚪ XSS — `admin/views/admin-settings.php:49` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-settings.php
+++ b/admin/views/admin-settings.php
@@ -49 +49 @@
+							// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo $active_tab == $key ? 'nav-tab-active' : ''; ?>"><?php echo $value; ?></a>
```

### ⚪ XSS — `admin/views/admin-settings.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-settings.php
+++ b/admin/views/admin-settings.php
@@ -55 +55 @@
+							// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo $active_tab == $key ? 'nav-tab-active' : ''; ?>"><?php echo $value; ?></a>
```

### ⚪ XSS — `admin/views/admin-settings.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-settings.php
+++ b/admin/views/admin-settings.php
@@ -78 +78 @@
+                                       // FIX: esc_html( $active_subtab )   /* or esc_attr / wp_kses_post depending on context */
                                        class="<?php echo $active_subtab == $mt_key ? 'marketing-opt-active' : ''; ?>"><?php echo $mt_value; ?></a>
```

### ⚪ XSS — `admin/views/setup-wizard.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -11 +11 @@
+					// FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="<?php echo $current_step == 'connect-mollie' ? 'active' : ''; ?>">
```

### ⚪ XSS — `admin/views/setup-wizard.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -15 +15 @@
+					// FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="<?php echo $current_step == 'create-profile' ? 'active' : ''; ?>">
```

### ⚪ XSS — `admin/views/setup-wizard.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -20 +20 @@
+					// FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="<?php echo $current_step == 'payment-test' ? 'active' : ''; ?>">
```

### ⚪ XSS — `admin/views/setup-wizard.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -24 +24 @@
+					// FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="<?php echo $current_step == 'first-product' ? 'active' : ''; ?>">
```

### ⚪ XSS — `admin/views/setup-wizard.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -34 +34 @@
+				     // FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 				     style='<?php echo $current_step != 'connect-mollie' ? 'display: none;' : ''; ?>'><?php
```

### ⚪ XSS — `admin/views/setup-wizard.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -38 +38 @@
+				     // FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 				     style='<?php echo $current_step != 'create-profile' ? 'display: none;' : ''; ?>'><?php
```

### ⚪ XSS — `admin/views/setup-wizard.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -43 +43 @@
+				     // FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 				     style='<?php echo $current_step != 'payment-test' ? 'display: none;' : ''; ?>'><?php
```

### ⚪ XSS — `admin/views/setup-wizard.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/setup-wizard.php
+++ b/admin/views/setup-wizard.php
@@ -47 +47 @@
+				     // FIX: esc_html( $current_step )   /* or esc_attr / wp_kses_post depending on context */
 				     style='<?php echo $current_step != 'first-product' ? 'display: none;' : ''; ?>'><?php
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/webhook-url-functions.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/webhook-url-functions.php
+++ b/includes/webhook-url-functions.php
@@ -162 +162 @@
+// FIX: json_decode($subscription_payments) OR unserialize($subscription_payments, ['allowed_classes' => false])
 $subscription_payments = unserialize(get_post_meta((int)$pt_subscription_id, '_payments', true));
```

---

```
======================================
Round Summary

Target:          paytium
Version:         5.0.3
Finding:         path_traversal via fwrite
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 1
Root Cause:      fwrite( $fh, $text );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
