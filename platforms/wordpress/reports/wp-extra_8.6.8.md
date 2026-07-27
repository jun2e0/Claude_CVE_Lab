# Vulnerability Scan Report — `wp-extra` v8.6.8

- Generated: 2026-07-27 12:07:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13635823e93656242fca9d0ee9a23d9f904710d023e1a8e550143762cf4c6699`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `src/WPSettings/Import.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/WPSettings/Import.php
+++ b/src/WPSettings/Import.php
@@ -44 +44 @@
+                // FIX: sanitize_file_name( basename( $operation_result ) ) + base-dir containment check
                 $operation_result = @file_put_contents($import_path, $import_content);
```

### 🟡 FILE_UPLOAD — `src/Modules/Common/Posts.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Modules/Common/Posts.php
+++ b/src/Modules/Common/Posts.php
@@ -98 +98 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload($file, $post_id);
```

### 🟢 PATH_TRAVERSAL — `src/WPSettings/Import.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/WPSettings/Import.php
+++ b/src/WPSettings/Import.php
@@ -49 +49 @@
+// FIX: sanitize_file_name( basename( $operation_result ) ) + base-dir containment check
 $operation_result = @file_put_contents($import_path, $import_backup);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Modules/Common/Posts.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:getimage_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_download_image() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `src/WPSettings/Restore.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/WPSettings/Restore.php
+++ b/src/WPSettings/Restore.php
@@ -29 +29 @@
+// FIX: json_decode($settings_json) OR unserialize($settings_json, ['allowed_classes' => false])
 $settings_json = unserialize(base64_decode($data));
```

---

```
======================================
Round Summary

Target:          wp-extra
Version:         8.6.8
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $operation_result = @file_put_contents($import_path, $import_content);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
