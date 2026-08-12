# Vulnerability Scan Report — `wp-maximum-upload-file-size` v3.0.5

- Generated: 2026-08-12 05:14:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5597256cc815dd727c468fff2dff0aa9fed9d838898b22be5a7802e5863d866f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hooks.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wmufs_admin_notice_ajax_object_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wmufs_admin_notice_ajax_object_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/codepopular-plugin-suggest.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wf-plugin-info-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/class-wmufs-chunk-files.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -407 +407 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `inc/class-wmufs-chunk-files.php:435` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -435 +435 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ FILE_UPLOAD — `inc/class-wmufs-chunk-files.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches media_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -133 +133 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $id = media_handle_upload('async-upload', $post_id, [], [
```

### ⚫ FILE_UPLOAD — `inc/class-wmufs-chunk-files.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches media_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -401 +401 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $attachment_id = media_handle_upload( 'async-upload', $post_id, $post_data, [
```

### ⚫ XSS — `inc/class-wmufs-chunk-files.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -161 +161 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html( apply_filters( "async_upload_{$type}", $id ) );
```

---

```
======================================
Round Summary

Target:          wp-maximum-upload-file-size
Version:         3.0.5
Finding:         broken_access_control via authed-ajax:wmufs_admin_notice_ajax_object_save
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      wp_ajax_wmufs_admin_notice_ajax_object_save -> wmufs_admin_notice_ajax_object_ca
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
