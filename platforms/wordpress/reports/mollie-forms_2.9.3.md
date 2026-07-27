# Vulnerability Scan Report — `mollie-forms` v2.9.3

- Generated: 2026-07-27 05:45:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dcf744aab0073cf9081f3e387c6ac03c161683af319eb3bd4f227c0a3ae3db61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `classes/Form.php:218` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -218 +218 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request(
```

### 🟢 OPEN_REDIRECT — `classes/Form.php:982` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -982 +982 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $successRedirect, home_url() ) )
 return wp_redirect($successRedirect);
```

### 🟢 OPEN_REDIRECT — `classes/Form.php:1005` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -1005 +1005 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $successRedirect, home_url() ) )
 return wp_redirect($successRedirect);
```

### 🟢 OPEN_REDIRECT — `classes/Form.php:1011` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -1011 +1011 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $errorRedirect, home_url() ) )
 return wp_redirect($errorRedirect);
```

### ⚪ FILE_UPLOAD — `classes/Form.php:581` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -581 +581 @@
+	                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	                        $file = wp_handle_upload($value, array('test_form' => false));
```

### ⚪ OPEN_REDIRECT — `classes/Form.php:706` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -706 +706 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 					wp_redirect($redirect . 'payment=' . $rfmpId);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `classes/Admin.php:799` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin.php
+++ b/classes/Admin.php
@@ -799 +799 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['post_type'], home_url() ) )
                 wp_redirect('?post_type=' . esc_html(sanitize_text_field($_REQUEST['post_type'])) . '&page=' . esc_html(sanitize_text_field($_REQUEST['page'])) . '&view=' . esc_html(sanitize_text_field($_REQUEST['view'])) . '&msg=cancel-ok');
```

### ⚫ OPEN_REDIRECT — `classes/Admin.php:828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin.php
+++ b/classes/Admin.php
@@ -828 +828 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['post_type'], home_url() ) )
                 wp_redirect('?post_type=' . esc_html(sanitize_text_field($_REQUEST['post_type'])) . '&page=' . esc_html(sanitize_text_field($_REQUEST['page'])) . '&view=' .
```

### ⚫ OPEN_REDIRECT — `classes/Admin.php:832` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin.php
+++ b/classes/Admin.php
@@ -832 +832 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['post_type'], home_url() ) )
                 wp_redirect('?post_type=' . esc_html(sanitize_text_field($_REQUEST['post_type'])) . '&page=' . esc_html(sanitize_text_field($_REQUEST['page'])) . '&view=' .
```

### ⚫ XSS — `classes/Admin.php:697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Admin.php
+++ b/classes/Admin.php
@@ -697 +697 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="post" value="<?php echo esc_attr(sanitize_text_field($_GET['post'] ?? '')); ?>">
```

### ⚫ XSS — `classes/Admin.php:701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Admin.php
+++ b/classes/Admin.php
@@ -701 +701 @@
+                       // FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr(sanitize_text_field($_GET['search'] ?? '')); ?>"
```

### ⚫ SQLI — `classes/Form.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Form.php
+++ b/classes/Form.php
@@ -303 +303 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $option )   /* never interpolate raw */
                     $option         = $this->db->get_row($this->db->prepare("SELECT * FROM {$this->mollieForms->getPriceOptionsTable()} WHERE id=%d", $_POST['rfmp_priceoptions_' . $postId]));
```

---

```
======================================
Round Summary

Target:          mollie-forms
Version:         2.9.3
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      $response = wp_remote_request(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
