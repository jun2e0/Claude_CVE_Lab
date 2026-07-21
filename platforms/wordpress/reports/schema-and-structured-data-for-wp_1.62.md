# Vulnerability Scan Report — `schema-and-structured-data-for-wp` v1.62

- Generated: 2026-07-17 08:48:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32fcd34ddea26a0df57790c49755d7a295f9738b6cd9a656590fe2b718c41c48`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin_section/class-saswp-newsletter-popup.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin_section/class-saswp-newsletter-popup.php
+++ b/admin_section/class-saswp-newsletter-popup.php
@@ -49 +49 @@
+// FIX: wp_http_validate_url( $api_url ) + host allowlist before the request
 wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 XSS — `modules/reviews/class-saswp-reviews-collection.php:386` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -386 +386 @@
+// FIX: esc_html( $reviews_list )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array('status' => true, 'message'=> $reviews_list));
```

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:831` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -831 +831 @@
+// FIX: json_decode($reviews_list) OR unserialize($reviews_list, ['allowed_classes' => false])
 $reviews_list = unserialize($post_meta['saswp_total_reviews'][0]);
```

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:1057` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -1057 +1057 @@
+// FIX: json_decode($selected_val) OR unserialize($selected_val, ['allowed_classes' => false])
 $selected_val = unserialize($post_meta['saswp_collection_where'][0]);
```

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:1092` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -1092 +1092 @@
+// FIX: json_decode($where_data) OR unserialize($where_data, ['allowed_classes' => false])
 $where_data = unserialize($post_meta['saswp_collection_where_data'][0]);
```

### 🟡 SSRF — `modules/reviews/class-saswp-reviews-form.php:143` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-form.php
+++ b/modules/reviews/class-saswp-reviews-form.php
@@ -143 +143 @@
+// FIX: wp_http_validate_url( $resultset ) + host allowlist before the request
 $resultset       = wp_remote_get($url);
```

### 🔵 FILE_UPLOAD — `admin_section/settings.php:707` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -707 +707 @@
-              $urls = wp_handle_upload($_FILES["saswp_import_backup"], array('test_form' => FALSE));    
+              // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+              $urls = wp_handle_upload($_FILES["saswp_import_backup"], array('test_form' => FALSE));
```

### 🔵 FILE_UPLOAD — `admin_section/settings.php:728` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -728 +728 @@
-               $urls = wp_handle_upload($_FILES["saswp_upload_rv_csv"], array('test_form' => FALSE));    
+               // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+               $urls = wp_handle_upload($_FILES["saswp_upload_rv_csv"], array('test_form' => FALSE));
```

### 🔵 FILE_UPLOAD — `modules/reviews/class-saswp-review-feature-frontend.php:741` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-review-feature-frontend.php
+++ b/modules/reviews/class-saswp-review-feature-frontend.php
@@ -741 +741 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded         = wp_handle_upload($file, $upload_overrides);
```

### 🔵 FILE_UPLOAD — `modules/reviews/class-saswp-review-feature-frontend.php:922` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-review-feature-frontend.php
+++ b/modules/reviews/class-saswp-review-feature-frontend.php
@@ -922 +922 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded         = wp_handle_upload($file, $upload_overrides);
```

---

```
======================================
Round Summary

Target:          schema-and-structured-data-for-wp
Version:         1.62
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' =
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
