# Vulnerability Scan Report — `wp-multilang` v2.4.31

- Generated: 2026-08-03 05:04:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b117f2ccc8191fa210293e3008d1a8b347a3b27f1ac6a8b80e28124625181734`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/class-wpm-openai.php:31` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wpm-openai.php
+++ b/includes/admin/class-wpm-openai.php
@@ -31 +31 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $end_point, [
```

### 🟢 XXE — `includes/wpm-translation-functions.php:767` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $string)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/wpm-translation-functions.php
+++ b/includes/wpm-translation-functions.php
@@ -767 +767 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $isHTML = $dom->loadHTML( '<?xml encoding="UTF-8"?>' . $string, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD );
```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-wpm-ajax.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpm-ajax.php
+++ b/includes/class-wpm-ajax.php
@@ -410 +410 @@
+// FIX: wp_http_validate_url( $api_url ) + host allowlist before the request
 wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ SSRF — `includes/class-wpm-ajax.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpm-ajax.php
+++ b/includes/class-wpm-ajax.php
@@ -474 +474 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ XSS — `includes/class-wpm-ajax.php:477` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpm-ajax.php
+++ b/includes/class-wpm-ajax.php
@@ -477 +477 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array('status'=>200, 'message'=>esc_html__('Submitted ','wp-multilang'), 'response'=> $response));
```

### ⚫ XSS — `includes/class-wpm-ajax.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpm-ajax.php
+++ b/includes/class-wpm-ajax.php
@@ -517 +517 @@
+// FIX: esc_html( $translated_urls )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($translated_urls);
```

### ⚫ XSS — `includes/admin/class-wpm-admin-edit-menus.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wpm-admin-edit-menus.php
+++ b/includes/admin/class-wpm-admin-edit-menus.php
@@ -118 +118 @@
+			// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 			<label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[<?php echo esc_attr( $i ); ?>]" id="<?php echo esc_attr($id) . '-' . esc_attr($code); ?>" value="<?php echo esc_attr( $code ); ?>"<?php checked( in_array( $code, $value ) ); ?>><?php echo esc_html( $language['name'] ); ?></label><br>
```

---

```
======================================
Round Summary

Target:          wp-multilang
Version:         2.4.31
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_get( $end_point, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
