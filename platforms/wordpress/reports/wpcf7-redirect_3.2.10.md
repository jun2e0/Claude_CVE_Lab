# Vulnerability Scan Report — `wpcf7-redirect` v3.2.10

- Generated: 2026-07-31 03:08:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8dd3b6b3f25f81de8da4c732110e9cb0486afe34c60bed5592ecded49228de90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `classes/aff/class-ext-accessibe.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/aff/class-ext-accessibe.php
+++ b/classes/aff/class-ext-accessibe.php
@@ -108 +108 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $key, $data );
```

### 🟡 SSRF — `classes/aff/class-ext-accessibe.php:564` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/aff/class-ext-accessibe.php
+++ b/classes/aff/class-ext-accessibe.php
@@ -564 +564 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response  = wp_remote_post( $this->api_url, $post_args );
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `classes/class-wpcf7r-save-files.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/class-wpcf7r-save-files.php
+++ b/classes/class-wpcf7r-save-files.php
@@ -166 +166 @@
+// FIX: strip CR/LF and sanitize before header( $file_path )
 header( 'Content-Length: ' . filesize( $file_path ) );
```

### ⚫ LFI — `classes/class-wpcf7r-save-files.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/classes/class-wpcf7r-save-files.php
+++ b/classes/class-wpcf7r-save-files.php
@@ -170 +170 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path );
```

### ⚫ XSS — `classes/class-wpcf7r-leads-manager.php:413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-wpcf7r-leads-manager.php
+++ b/classes/class-wpcf7r-leads-manager.php
@@ -413 +413 @@
+					// FIX: esc_html( $_GET['cf7_field_meta_key'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo isset( $_GET['cf7_field_meta_key'] ) ? esc_attr( sanitize_text_field( $_GET['cf7_field_meta_key'] ) ) : ''; ?>"
```

### ⚫ XSS — `classes/class-wpcf7r-leads-manager.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-wpcf7r-leads-manager.php
+++ b/classes/class-wpcf7r-leads-manager.php
@@ -419 +419 @@
+					// FIX: esc_html( $_GET['cf7_field_meta_value'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo isset( $_GET['cf7_field_meta_value'] ) ? esc_attr( sanitize_text_field( $_GET['cf7_field_meta_value'] ) ) : ''; ?>"
```

### ⚫ XSS — `classes/class-wpcf7r-user.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-wpcf7r-user.php
+++ b/classes/class-wpcf7r-user.php
@@ -149 +149 @@
+						// FIX: esc_html( $field['user_field_key'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="<?php echo esc_attr( $field['user_field_key'] ); ?>" value="<?php echo esc_attr( $value ); ?>">
```

---

```
======================================
Round Summary

Target:          wpcf7-redirect
Version:         3.2.10
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      update_option( $key, $data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
