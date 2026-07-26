# Vulnerability Scan Report — `powerkit` v3.1.0

- Generated: 2026-07-26 11:24:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27bff9e75ba115f74af60ca3b59a2fcd031cf326ed9d2dd7e71552e2799e197d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ SSRF — `modules/opt-in-forms/admin/class-powerkit-opt-in-forms-admin.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/opt-in-forms/admin/class-powerkit-opt-in-forms-admin.php
+++ b/modules/opt-in-forms/admin/class-powerkit-opt-in-forms-admin.php
@@ -555 +555 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://api.mailerlite.com/api/v2/groups', array(
```

### ⚫ SSRF — `modules/opt-in-forms/helpers/helper-powerkit-opt-in-forms.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/opt-in-forms/helpers/helper-powerkit-opt-in-forms.php
+++ b/modules/opt-in-forms/helpers/helper-powerkit-opt-in-forms.php
@@ -183 +183 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### ⚫ XSS — `modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
+++ b/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
@@ -82 +82 @@
+				// FIX: esc_html( $markup )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="search-input" name="pk-post-format-<?php echo esc_attr( $markup ); ?>" type="text" placeholder="<?php esc_html_e( 'Enter URL', 'powerkit' ); ?>" value="<?php echo esc_attr( $url ); ?>">
```

### ⚫ XSS — `modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
+++ b/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
@@ -84 +84 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="canvas"><?php echo wp_kses( $this->wp_oembed_get( $url ), powerkit_oembed_allowed_html() ); ?></div>
```

### ⚫ XSS — `modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
+++ b/modules/post-format-ui/admin/class-powerkit-post-format-ui-admin.php
@@ -108 +108 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses( $this->wp_oembed_get( $url ), powerkit_oembed_allowed_html() );
```

---

```
======================================
Round Summary

Target:          powerkit
Version:         3.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
