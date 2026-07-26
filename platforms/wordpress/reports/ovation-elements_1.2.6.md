# Vulnerability Scan Report — `ovation-elements` v1.2.6

- Generated: 2026-07-26 06:38:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `826e0df37fb2b0fe2adfc6f4e10f95c18ebe412725f2fcdce80a592d9a50e37a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 11 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template1.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template1.php
+++ b/includes/templates/edit-slider-template1.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template2.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template2.php
+++ b/includes/templates/edit-slider-template2.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template3.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template3.php
+++ b/includes/templates/edit-slider-template3.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template4.php:19` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template4.php
+++ b/includes/templates/edit-slider-template4.php
@@ -19 +19 @@
+// FIX: json_decode($selected_posts) OR unserialize($selected_posts, ['allowed_classes' => false])
 $selected_posts = $selected_posts ? maybe_unserialize($selected_posts) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template5.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template5.php
+++ b/includes/templates/edit-slider-template5.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template6.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template6.php
+++ b/includes/templates/edit-slider-template6.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template7.php:19` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template7.php
+++ b/includes/templates/edit-slider-template7.php
@@ -19 +19 @@
+// FIX: json_decode($selected_posts) OR unserialize($selected_posts, ['allowed_classes' => false])
 $selected_posts = $selected_posts ? maybe_unserialize($selected_posts) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template7.php:24` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template7.php
+++ b/includes/templates/edit-slider-template7.php
@@ -24 +24 @@
+// FIX: json_decode($button_data) OR unserialize($button_data, ['allowed_classes' => false])
 $button_data = $button_data ? maybe_unserialize($button_data) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template7.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template7.php
+++ b/includes/templates/edit-slider-template7.php
@@ -28 +28 @@
+// FIX: json_decode($video_data) OR unserialize($video_data, ['allowed_classes' => false])
 $video_data = $video_data ? maybe_unserialize($video_data) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template8.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template8.php
+++ b/includes/templates/edit-slider-template8.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

### 🟡 DESERIALIZE — `includes/templates/edit-slider-template9.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/edit-slider-template9.php
+++ b/includes/templates/edit-slider-template9.php
@@ -18 +18 @@
+// FIX: json_decode($slides) OR unserialize($slides, ['allowed_classes' => false])
 $slides = $slides ? maybe_unserialize($slides) : array();
```

## Cross-verified false positives

### ⚫ SSRF — `ajax/ajax.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.php
+++ b/ajax/ajax.php
@@ -129 +129 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args);
```

### ⚫ FILE_UPLOAD — `includes/admin-settings.php:1139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings.php
+++ b/includes/admin-settings.php
@@ -1139 +1139 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $upload = wp_handle_upload($file, ['test_form' => false]);
```

### ⚫ LFI — `includes/fetch-api.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/fetch-api.php
+++ b/includes/fetch-api.php
@@ -11 +11 @@
+// FIX: use an allowlist; validate_file($postData) and restrict to a known base dir
 $postData = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          ovation-elements
Version:         1.2.6
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 3
Root Cause:      $slides = $slides ? maybe_unserialize($slides) : array();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
