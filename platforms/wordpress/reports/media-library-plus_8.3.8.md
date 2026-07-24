# Vulnerability Scan Report — `media-library-plus` v8.3.8

- Generated: 2026-07-24 06:41:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3fab524194ff6fe932322dcc0f3bda7a1aef09c8012c56e6320c7f5a4f6bbdf7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `media-library-plus.php:1100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/media-library-plus.php
+++ b/media-library-plus.php
@@ -1100 +1100 @@
+          // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
           if( move_uploaded_file($_FILES['file']['tmp_name'], $filename) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `media-library-plus.php:261` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mlpp_create_new_ng_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'mlpp_create_new_ng_gallery' -> mlpp_create_new_ng_gallery() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `media-library-plus.php:1071` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/media-library-plus.php
+++ b/media-library-plus.php
@@ -1071 +1071 @@
+         // FIX: esc_html( $_FILES['file'] )   /* or esc_attr / wp_kses_post depending on context */
          echo esc_html('Error: ' . $_FILES['file']['error'] . '<br>');
```

### ⚫ XSS — `media-library-plus.php:1083` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/media-library-plus.php
+++ b/media-library-plus.php
@@ -1083 +1083 @@
+            // FIX: esc_html( $_FILES['file'] )   /* or esc_attr / wp_kses_post depending on context */
             jQuery("#folder-message").html("<span class='mlp-warning'><?php echo esc_html($_FILES['file']['name'] . esc_html__(' file\'s type is invalid.', 'maxgalleria-media-library')); ?></span>");
```

### ⚫ XSS — `media-library-plus.php:5566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/media-library-plus.php
+++ b/media-library-plus.php
@@ -5566 +5566 @@
+			// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			die( json_encode( array( 'error' => sprintf( esc_html__( 'Failed resize: %s is an invalid image ID.', 'maxgalleria-media-library' ), esc_html( $_REQUEST['id'] ) ) ) ) );
```

---

```
======================================
Round Summary

Target:          media-library-plus
Version:         8.3.8
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      if( move_uploaded_file($_FILES['file']['tmp_name'], $filename) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
