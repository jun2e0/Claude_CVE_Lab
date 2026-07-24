# Vulnerability Scan Report — `mobile-menu` v2.8.8

- Generated: 2026-07-24 12:19:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f393d7eb743796a8e14bd941e35ccedc4533b3ab7799944e64b81c883c596156`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-wp-mobile-menu-core.php:995` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-mobile-menu-core.php
+++ b/includes/class-wp-mobile-menu-core.php
@@ -995 +995 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 DESERIALIZE — `includes/plugin-settings/lib/class-mobile-menu-options.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/class-mobile-menu-options.php
+++ b/includes/plugin-settings/lib/class-mobile-menu-options.php
@@ -228 +228 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->adminOptions = unserialize( $currentOptions );
```

### 🔵 LFI — `includes/class-wp-mobile-menu-core.php:1027` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-mobile-menu-core.php
+++ b/includes/class-wp-mobile-menu-core.php
@@ -1027 +1027 @@
+            // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
             $file_content = file_get_contents( WP_MOBILE_MENU_PLUGIN_PATH . 'includes/demo-content/' . $file );
```

### 🔵 LFI — `includes/class-wp-mobile-menu-core.php:1032` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-mobile-menu-core.php
+++ b/includes/class-wp-mobile-menu-core.php
@@ -1032 +1032 @@
+                // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
                 $file_content = file_get_contents( $file['tmp_name'] );
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -119 +119 @@
+				// FIX: esc_html( $fontFamily )   /* or esc_attr / wp_kses_post depending on context */
 				font-family: <?php echo $fontFamily ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -120 +120 @@
+				// FIX: esc_html( $color )   /* or esc_attr / wp_kses_post depending on context */
 				color: <?php echo $color ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -121 +121 @@
+				// FIX: esc_html( $fontSize )   /* or esc_attr / wp_kses_post depending on context */
 				font-size: <?php echo $fontSize ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -122 +122 @@
+				// FIX: esc_html( $fontWeight )   /* or esc_attr / wp_kses_post depending on context */
 				font-weight: <?php echo $fontWeight ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -123 +123 @@
+				// FIX: esc_html( $fontStyle )   /* or esc_attr / wp_kses_post depending on context */
 				font-style: <?php echo $fontStyle ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -124 +124 @@
+				// FIX: esc_html( $lineHeight )   /* or esc_attr / wp_kses_post depending on context */
 				line-height: <?php echo $lineHeight ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -125 +125 @@
+				// FIX: esc_html( $letterSpacing )   /* or esc_attr / wp_kses_post depending on context */
 				letter-spacing: <?php echo $letterSpacing ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -126 +126 @@
+				// FIX: esc_html( $textTransform )   /* or esc_attr / wp_kses_post depending on context */
 				text-transform: <?php echo $textTransform ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -127 +127 @@
+				// FIX: esc_html( $fontVariant )   /* or esc_attr / wp_kses_post depending on context */
 				font-variant: <?php echo $fontVariant ?>;
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -160 +160 @@
+	// FIX: esc_html( $isDarkBody )   /* or esc_attr / wp_kses_post depending on context */
 	<body class='<?php echo $isDarkBody ? 'dark' : '' ?>'>
```

### ⚪ XSS — `includes/plugin-settings/lib/iframe-font-preview.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/iframe-font-preview.php
+++ b/includes/plugin-settings/lib/iframe-font-preview.php
@@ -168 +168 @@
+			// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p>' . str_replace( "\n", '</p><p>', $text ) . '</p>';
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25375 +25375 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `includes/plugin-settings/lib/class-admin-page.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/class-admin-page.php
+++ b/includes/plugin-settings/lib/class-admin-page.php
@@ -396 +396 @@
+                    // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo MobileMenuAdminNotification::formNotification( __( 'Settings saved.', 'mobile-menu' ), esc_html( $_GET['message'] ) );
```

### ⚫ XSS — `includes/plugin-settings/lib/class-admin-page.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-settings/lib/class-admin-page.php
+++ b/includes/plugin-settings/lib/class-admin-page.php
@@ -399 +399 @@
+                        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo MobileMenuAdminNotification::formNotification( __( 'Settings reset to default.', 'mobile-menu' ), esc_html( $_GET['message'] ) );
```

---

```
======================================
Round Summary

Target:          mobile-menu
Version:         2.8.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      15  FalsePositives(x-verified): 4
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
