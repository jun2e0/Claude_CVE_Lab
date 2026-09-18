# Vulnerability Scan Report — `redi-restaurant-reservation` v26.3.0

- Generated: 2026-09-18 06:15:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `392cc9b9fe2b17a016dd3c457d0fe346d53794e95e9cf9ba0ab7cf288ba86ead`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `redi-restaurant-reservation.php:3282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redi-restaurant-reservation.php
+++ b/redi-restaurant-reservation.php
@@ -3282 +3282 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded = wp_handle_upload($file, array('test_form' => false));
```

### 🟡 XSS — `templates/frontend.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/frontend.php
+++ b/templates/frontend.php
@@ -34 +34 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode('[TheChamp-Login redirect_url="' . $url . '"]') ?>
```

### 🟡 XSS — `templates/frontend_v2.php:182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/frontend_v2.php
+++ b/templates/frontend_v2.php
@@ -182 +182 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode('[TheChamp-Login redirect_url="' . $url . '"]') ?>
```

### ⚪ CONTENT_DELETE — `redi-restaurant-reservation.php:1593` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/redi-restaurant-reservation.php
+++ b/redi-restaurant-reservation.php
@@ -1593 +1593 @@
+                // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                 wp_delete_post($id, $hard);
```

### 🔶 XSS — `redi-restaurant-reservation.php:3009` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin.php:498` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=time_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin.php:848` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/confirm.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=time_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin_welcome_no_key.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `functions/feedback.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/feedback.php
+++ b/functions/feedback.php
@@ -78 +78 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($googleFormsURL, array(
```

### ⚫ XSS — `redi-restaurant-reservation.php:2656` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redi-restaurant-reservation.php
+++ b/redi-restaurant-reservation.php
@@ -2656 +2656 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $data );
```

### ⚫ XSS — `templates/admin.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -118 +118 @@
+    // FIX: esc_html( $_GET['sm'] )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tab_wrap <?php echo isset($_GET['sm']) ? htmlspecialchars($_GET['sm']) : ""; if (!isset($_GET['sm']) || (isset($_GET['sm']) && $_GET['sm'] == 'free')): ?>redi-admin-left<?php endif ?>">
```

### ⚫ XSS — `templates/admin_welcome_no_page.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin_welcome_no_page.php
+++ b/templates/admin_welcome_no_page.php
@@ -40 +40 @@
+                        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo add_query_arg('no_page', 'true', esc_url($_SERVER['REQUEST_URI'])); ?>" class="account_activation" ><?php _e('Next', 'redi-restaurant-reservation'); ?></a>
```

---

```
======================================
Round Summary

Target:          redi-restaurant-reservation
Version:         26.3.0
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 4
Root Cause:      $uploaded = wp_handle_upload($file, array('test_form' => false));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
