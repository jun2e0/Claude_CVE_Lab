# Vulnerability Scan Report — `bp-better-messages` v2.15.19

- Generated: 2026-07-22 09:43:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cd5d90fc2f17237c1ac54bc8f9b64e006bdfd4b9891c28f06c33b5383de9fdb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `addons/ai/ai.php:1301` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/addons/ai/ai.php
+++ b/addons/ai/ai.php
@@ -1301 +1301 @@
+            // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
             $include = $request->get_param('include');
```

### 🟠 LFI — `addons/ai/ai.php:1302` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/addons/ai/ai.php
+++ b/addons/ai/ai.php
@@ -1302 +1302 @@
+            // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
             if ( ! empty( $include ) ) {
```

### 🟠 LFI — `addons/ai/ai.php:1303` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/addons/ai/ai.php
+++ b/addons/ai/ai.php
@@ -1303 +1303 @@
+                // FIX: use an allowlist; validate_file($query_args['post__in']) and restrict to a known base dir
                 $query_args['post__in'] = array_map( 'intval', (array) $include );
```

### 🟠 HEADER_INJECTION — `addons/files.php:1691` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/addons/files.php
+++ b/addons/files.php
@@ -1691 +1691 @@
+                    // FIX: strip CR/LF and sanitize before header( $prefix )
                     header( 'X-Accel-Redirect: ' . $prefix . $relative_path );
```

### 🟠 LFI — `inc/chats.php:524` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/chats.php
+++ b/inc/chats.php
@@ -524 +524 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include');
```

### 🟠 LFI — `inc/chats.php:525` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/chats.php
+++ b/inc/chats.php
@@ -525 +525 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if ( ! empty( $include ) ) {
```

### 🟠 LFI — `inc/chats.php:526` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/chats.php
+++ b/inc/chats.php
@@ -526 +526 @@
+            // FIX: use an allowlist; validate_file($query_args['post__in']) and restrict to a known base dir
             $query_args['post__in'] = array_map( 'intval', (array) $include );
```

### 🟡 SQLI — `inc/api/admin.php:972` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/api/admin.php
+++ b/inc/api/admin.php
@@ -972 +972 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $messages )   /* never interpolate raw */
 $messages = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 PATH_TRAVERSAL — `addons/emojis.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/emojis.php
+++ b/addons/emojis.php
@@ -128 +128 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 @unlink( $path );
```

### 🟢 HEADER_INJECTION — `addons/files.php:1486` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/addons/files.php
+++ b/addons/files.php
@@ -1486 +1486 @@
+// FIX: strip CR/LF and sanitize before header( $disposition )
 header( 'Content-Disposition: ' . $disposition . '; filename="' . $safe_name . '"' );
```

### 🟢 PATH_TRAVERSAL — `addons/files.php:2073` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/addons/files.php
+++ b/addons/files.php
@@ -2073 +2073 @@
+// FIX: sanitize_file_name( basename( $written ) ) + base-dir containment check
 $written = fwrite( $output, $chunk );
```

### 🟢 FILE_UPLOAD — `addons/stickers/rest.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -230 +230 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! @move_uploaded_file( $file['tmp_name'], $dest ) ) {
```

### 🟢 PATH_TRAVERSAL — `addons/stickers/rest.php:249` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -249 +249 @@
+// FIX: sanitize_file_name( basename( $dest ) ) + base-dir containment check
 @unlink( $dest );
```

### 🟢 FILE_UPLOAD — `addons/stickers/rest.php:459` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -459 +459 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! @move_uploaded_file( $file['tmp_name'], $dest ) ) {
```

### 🟢 PATH_TRAVERSAL — `addons/stickers/rest.php:480` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -480 +480 @@
+// FIX: sanitize_file_name( basename( $old_local ) ) + base-dir containment check
 @unlink( $old_local );
```

### 🟢 PATH_TRAVERSAL — `addons/stickers/rest.php:536` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -536 +536 @@
+// FIX: sanitize_file_name( basename( $old_local ) ) + base-dir containment check
 @unlink( $old_local );
```

### 🟢 PATH_TRAVERSAL — `addons/stickers/rest.php:690` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/stickers/rest.php
+++ b/addons/stickers/rest.php
@@ -690 +690 @@
+// FIX: sanitize_file_name( basename( $old_local ) ) + base-dir containment check
 @unlink( $old_local );
```

### 🟢 XSS — `inc/api/live-chat-builder.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/api/live-chat-builder.php
+++ b/inc/api/live-chat-builder.php
@@ -60 +60 @@
+// FIX: esc_html( $button_html )   /* or esc_attr / wp_kses_post depending on context */
 <div class="bm-lcb-button-host"><?php echo $button_html; ?></div>
```

### 🔵 HEADER_INJECTION — `addons/files.php:1525` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/files.php
+++ b/addons/files.php
@@ -1525 +1525 @@
+                    // FIX: strip CR/LF and sanitize before header( $prefix )
                     header( 'X-Accel-Redirect: ' . $prefix . $relative_path );
```

### 🔵 SQLI — `inc/rest-api.php:1574` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/rest-api.php
+++ b/inc/rest-api.php
@@ -1574 +1574 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $messages )   /* never interpolate raw */
                 $messages = $wpdb->get_results($sql);
```

### 🔵 SQLI — `inc/rest-api.php:1588` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/rest-api.php
+++ b/inc/rest-api.php
@@ -1588 +1588 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $messages )   /* never interpolate raw */
                     $messages = $wpdb->get_results( $query );
```

### 🔵 SQLI — `inc/rest-api.php:1597` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/rest-api.php
+++ b/inc/rest-api.php
@@ -1597 +1597 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $messages )   /* never interpolate raw */
                     $messages = $wpdb->get_results( $query );
```

## Cross-verified false positives

### ⚫ LFI — `addons/files.php:2056` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/addons/files.php
+++ b/addons/files.php
@@ -2056 +2056 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             $input = fopen( 'php://input', 'rb' );
```

### ⚫ SSRF — `addons/buddyboss.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/buddyboss.php
+++ b/addons/buddyboss.php
@@ -244 +244 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($onesignal_post_url, $request);
```

### ⚫ SSRF — `addons/onesignal.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/onesignal.php
+++ b/addons/onesignal.php
@@ -92 +92 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($onesignal_post_url, $request);
```

### ⚫ SSRF — `addons/onesignal.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/onesignal.php
+++ b/addons/onesignal.php
@@ -132 +132 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($onesignal_post_url, $request);
```

### ⚫ XSS — `addons/ai/ai.php:3673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/ai/ai.php
+++ b/addons/ai/ai.php
@@ -3673 +3673 @@
+                 // FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
                  data-settings="<?php echo esc_attr(json_encode($settings)); ?>"
```

### ⚫ SQLI — `inc/api/admin.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/admin.php
+++ b/inc/api/admin.php
@@ -453 +453 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $user_ids )   /* never interpolate raw */
             $user_ids = $wpdb->get_results( $wpdb->prepare("
```

### ⚫ SQLI — `inc/api/admin.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/admin.php
+++ b/inc/api/admin.php
@@ -536 +536 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $user_ids )   /* never interpolate raw */
             $user_ids = $wpdb->get_results( $wpdb->prepare("
```

### ⚫ SQLI — `inc/api/bulk-message.php:1235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/api/bulk-message.php
+++ b/inc/api/bulk-message.php
@@ -1235 +1235 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $message )   /* never interpolate raw */
             $message = $wpdb->get_row( $wpdb->prepare(
```

### ⚫ SQLI — `inc/chats.php:661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/chats.php
+++ b/inc/chats.php
@@ -661 +661 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $user_ids )   /* never interpolate raw */
         $user_ids = $wpdb->get_col( $wpdb->prepare(
```

### ⚫ XSS — `inc/chats.php:1711` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/chats.php
+++ b/inc/chats.php
@@ -1711 +1711 @@
+        // FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
         <div class="bm-chat-settings" data-chat-id="<?php echo esc_attr($post->ID); ?>" data-thread-id="<?php echo esc_attr($thread_id ? $thread_id : ''); ?>" data-inbox-url="<?php echo esc_attr($inbox_url); ?>" data-settings="<?php echo esc_attr(json_encode($settings)); ?>" data-roles="<?php echo esc_attr(json_encode($roles)); ?>" data-is-websocket="<?php echo esc_attr($is_websocket); ?>">
```

---

```
======================================
Round Summary

Target:          bp-better-messages
Version:         2.15.19
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 10
Root Cause:      $include = $request->get_param('include');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
