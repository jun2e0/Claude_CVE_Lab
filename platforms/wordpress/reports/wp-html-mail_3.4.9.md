# Vulnerability Scan Report — `wp-html-mail` v3.4.9

- Generated: 2026-08-02 12:33:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02c53dc07d1d98e15d0164f479c80eb45e300daae777838cdd748a9d7c8031aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟢 likely_true_positive_dataflow | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-haet-mail.php:640` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -640 +640 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug  = print_r( $email, true );
```

### 🟠 XSS — `includes/class-haet-mail.php:641` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -641 +641 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug .= '=====POST:' . print_r( $_POST, true ) . "\n\n";
```

### 🟠 XSS — `includes/class-haet-mail.php:642` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -642 +642 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug .= '=====GET:' . print_r( $_GET, true ) . "\n\n";
```

### 🟠 XSS — `includes/class-haet-mail.php:643` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -643 +643 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug .= 'SENDER-PLUGIN: ' . print_r( $sender_plugin, true ) . "\n\n";
```

### 🟠 XSS — `includes/class-haet-mail.php:644` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -644 +644 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug .= 'ACTIVE-PLUGINS: <pre>' . print_r( Haet_Sender_Plugin::get_active_plugins(), true ) . "\n\n";
```

### 🟠 XSS — `includes/class-haet-mail.php:649` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -649 +649 @@
+			// FIX: esc_html( $debug )   /* or esc_attr / wp_kses_post depending on context */
 			$debug .= print_r( $original_email, true );
```

### 🟠 PATH_TRAVERSAL — `includes/class-haet-mail.php:650` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -650 +650 @@
+			// FIX: sanitize_file_name( basename( $debug_filename ) ) + base-dir containment check
 			file_put_contents( $debug_filename, $debug );
```

### 🟠 OPTIONS_WRITE — `includes/class-haet-sender-plugin.php:443` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-sender-plugin.php
+++ b/includes/class-haet-sender-plugin.php
@@ -443 +443 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'haet_mail_plugin_options', $new_options );
```

### 🟢 OPTIONS_WRITE — `includes/class-haet-mail.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -171 +171 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'haet_mail_theme_options', $options );
```

### 🟢 OPTIONS_WRITE — `includes/class-haet-mail.php:389` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-mail.php
+++ b/includes/class-haet-mail.php
@@ -389 +389 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'haet_mail_theme_options', $options );
```

### 🟢 OPTIONS_WRITE — `includes/class-haet-sender-plugin.php:415` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-haet-sender-plugin.php
+++ b/includes/class-haet-sender-plugin.php
@@ -415 +415 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'haet_mail_plugin_options', $options );
```

### 🟢 XSS — `includes/class-mailbuilder.php:310` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailbuilder.php
+++ b/includes/class-mailbuilder.php
@@ -310 +310 @@
+// FIX: esc_html( $header_hidden )   /* or esc_attr / wp_kses_post depending on context */
 <div id="mailbuilder-header" class="<?php echo ( $header_hidden ? 'mailbuilder-hidden' : '' ); ?>">
```

### 🟢 XSS — `includes/class-mailbuilder.php:320` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailbuilder.php
+++ b/includes/class-mailbuilder.php
@@ -320 +320 @@
+// FIX: esc_html( $footer_hidden )   /* or esc_attr / wp_kses_post depending on context */
 <div id="mailbuilder-footer" class="<?php echo ( $footer_hidden ? 'mailbuilder-hidden' : '' ); ?>">
```

### 🟢 XSS — `includes/class-mailbuilder.php:379` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailbuilder.php
+++ b/includes/class-mailbuilder.php
@@ -379 +379 @@
+// FIX: esc_html( $css_desktop )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class="mailbuilder-css-desktop" name="mailbuilder_css_desktop" id="mailbuilder_css_desktop"><?php echo $css_desktop; ?></textarea>
```

### 🟢 XSS — `includes/class-mailbuilder.php:389` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailbuilder.php
+++ b/includes/class-mailbuilder.php
@@ -389 +389 @@
+// FIX: esc_html( $css_mobile )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class="mailbuilder-css-mobile" name="mailbuilder_css_mobile" id="mailbuilder_css_mobile"><?php echo $css_mobile; ?></textarea>
```

## Cross-verified false positives

### ⚫ XSS — `views/admin/settings.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings.php
+++ b/views/admin/settings.php
@@ -26 +26 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" id="haet_mail_form" action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>">
```

---

```
======================================
Round Summary

Target:          wp-html-mail
Version:         3.4.9
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      $debug  = print_r( $email, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
