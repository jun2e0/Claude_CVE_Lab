# Vulnerability Scan Report — `translatepress-multilingual` v3.2.6

- Generated: 2026-07-31 01:00:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb0a76b6cb3364b5984c1afa5d519d14927a88c1bda6c441f03ea266024a741e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/compatibility-functions.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/compatibility-functions.php
+++ b/includes/compatibility-functions.php
@@ -170 +170 @@
+    // FIX: esc_html( $_REQUEST['print-products'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf' && class_exists('\WooCommerce_Print_Products') ) {
```

### 🟠 XSS — `includes/compatibility-functions.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/compatibility-functions.php
+++ b/includes/compatibility-functions.php
@@ -180 +180 @@
+    // FIX: esc_html( $_REQUEST['print-products'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf' && class_exists('\WooCommerce_Print_Products') ) {
```

### 🟡 SSRF — `includes/class-ai-api-key-check.php:226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-api-key-check.php
+++ b/includes/class-ai-api-key-check.php
@@ -226 +226 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $this->store_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 XSS — `includes/class-editor-api-regular-strings.php:61` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-editor-api-regular-strings.php
+++ b/includes/class-editor-api-regular-strings.php
@@ -61 +61 @@
+// FIX: esc_html( $dictionary_by_original )   /* or esc_attr / wp_kses_post depending on context */
 echo trp_safe_json_encode( $dictionary_by_original );//phpcs:ignore
```

### 🟡 XSS — `includes/class-editor-api-regular-strings.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-editor-api-regular-strings.php
+++ b/includes/class-editor-api-regular-strings.php
@@ -196 +196 @@
+// FIX: esc_html( $update_strings )   /* or esc_attr / wp_kses_post depending on context */
 echo trp_safe_json_encode( $update_strings ); // phpcs:ignore
```

### 🟡 LFI — `includes/class-onboarding.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-onboarding.php
+++ b/includes/class-onboarding.php
@@ -64 +64 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include_once($file);
```

### 🟡 XSS — `includes/string-translation/class-string-translation-api-gettext.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/string-translation/class-string-translation-api-gettext.php
+++ b/includes/string-translation/class-string-translation-api-gettext.php
@@ -166 +166 @@
+// FIX: esc_html( $dictionary_by_original )   /* or esc_attr / wp_kses_post depending on context */
 echo trp_safe_json_encode( array('dictionary' => $dictionary_by_original ) ); //phpcs:ignore
```

### 🔵 XSS — `includes/class-editor-api-regular-strings.php:350` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-editor-api-regular-strings.php
+++ b/includes/class-editor-api-regular-strings.php
@@ -350 +350 @@
+						// FIX: esc_html( $dictionaries )   /* or esc_attr / wp_kses_post depending on context */
 						echo trp_safe_json_encode( $dictionaries );//phpcs:ignore
```

### ⚪ XSS — `partials/language-switcher-shortcode.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/partials/language-switcher-shortcode.php
+++ b/partials/language-switcher-shortcode.php
@@ -10 +10 @@
+// FIX: esc_html( $_GET['trp-edit-translation'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="trp-language-switcher trp-language-switcher-container" data-no-translation <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?>>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-language-switcher.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -306 +306 @@
+        // FIX: esc_html( $floater_class )   /* or esc_attr / wp_kses_post depending on context */
         <div id="trp-floater-ls" onclick="" data-no-translation class="trp-language-switcher-container <?php echo esc_attr( $floater_class ); ?>" <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?>>
```

### ⚫ XSS — `includes/class-language-switcher.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -315 +315 @@
+            // FIX: esc_html( $floater_flags_class )   /* or esc_attr / wp_kses_post depending on context */
             <div id="trp-floater-ls-language-list" class="<?php echo esc_attr( $floater_flags_class );?>" <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : ''?>>
```

### ⚫ XSS — `includes/class-language-switcher.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -358 +358 @@
+                        // FIX: esc_html( $_GET['trp-edit-translation'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?> title="<?php echo esc_attr( $name ); ?>">
```

---

```
======================================
Round Summary

Target:          translatepress-multilingual
Version:         3.2.6
Finding:         xss via print
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
