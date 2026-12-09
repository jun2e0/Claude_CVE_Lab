# Vulnerability Scan Report — `responsive-lightbox` v2.7.13

- Generated: 2026-12-09 11:36:54Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c8fe430ed5aecce9c32ccbe752d4da5a34cec48538987810b5f77f11b489f3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/galleries/trait-gallery-ajax.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/galleries/trait-gallery-ajax.php
+++ b/includes/galleries/trait-gallery-ajax.php
@@ -43 +43 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->get_gallery_page_content( (int) $_POST['gallery_id'], (int) $_POST['gallery_no'], $preview );
```

### 🟡 XSS — `includes/class-settings-api.php:429` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings-api.php
+++ b/includes/class-settings-api.php
@@ -429 +429 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 SSRF — `responsive-lightbox.php:1160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/responsive-lightbox.php
+++ b/responsive-lightbox.php
@@ -1160 +1160 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟢 CONTENT_DELETE — `includes/class-folders.php:1120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_term`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_term

**Suggested fix (diff):**

```diff
--- a/includes/class-folders.php
+++ b/includes/class-folders.php
@@ -1120 +1120 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 if ( is_wp_error( wp_delete_term( $term_id, $taxonomy ) ) )
```

### 🔶 XSS — `includes/galleries/trait-gallery-ajax.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/class-remote-library.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-remote-library.php
+++ b/includes/class-remote-library.php
@@ -564 +564 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded_image = wp_upload_bits( $file_name, null, $image_bits, current_time( 'Y/m' ) );
```

### ⚫ FILE_UPLOAD — `includes/class-remote-library.php:587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-remote-library.php
+++ b/includes/class-remote-library.php
@@ -587 +587 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_upload(
```

---

```
======================================
Round Summary

Target:          responsive-lightbox
Version:         2.7.13
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      echo $this->get_gallery_page_content( (int) $_POST['gallery_id'], (int) $_POST['
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
