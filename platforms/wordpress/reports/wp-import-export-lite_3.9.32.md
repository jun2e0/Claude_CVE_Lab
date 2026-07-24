# Vulnerability Scan Report — `wp-import-export-lite` v3.9.32

- Generated: 2026-07-24 08:29:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b2516529d9fdff5fd4e472d0c6cc5a3e48829063bf9462274b7b04366ade815b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/classes/class-wpie-common-action.php:408` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-wpie-common-action.php
+++ b/includes/classes/class-wpie-common-action.php
@@ -408 +408 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $movefile = wp_handle_upload( $_FILES[ 'wpie_template_file' ], array( 'test_form' => false, 'test_type' => false ) );
```

### 🟠 LFI — `includes/classes/import/extensions/local-upload/class-wpie-local-upload.php:103` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/classes/import/extensions/local-upload/class-wpie-local-upload.php
+++ b/includes/classes/import/extensions/local-upload/class-wpie-local-upload.php
@@ -103 +103 @@
+                                        // FIX: use an allowlist; validate_file($in) and restrict to a known base dir
                                         $in = fopen( $_FILES[ 'local_file' ][ 'tmp_name' ], "rb" );
```

### 🟢 LFI — `includes/classes/class-wpie-common-action.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-wpie-common-action.php
+++ b/includes/classes/class-wpie-common-action.php
@@ -414 +414 @@
+// FIX: use an allowlist; validate_file($template_data) and restrict to a known base dir
 $template_data = file_get_contents( $file_path );
```

### 🟢 PATH_TRAVERSAL — `includes/classes/class-wpie-common-action.php:465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-wpie-common-action.php
+++ b/includes/classes/class-wpie-common-action.php
@@ -465 +465 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 unlink( $file_path );
```

### 🟢 RCE — `includes/classes/import/class-wpie-import-base.php:125` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/classes/import/class-wpie-import-base.php
+++ b/includes/classes/import/class-wpie-import-base.php
@@ -125 +125 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $callback, $value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-common-action.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_delete_tempaltes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_delete_tempaltes() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-common-action.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_tempalte_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_tempalte_import() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-common-action.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_save_advance_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_save_advance_option() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-common-action.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_update_process_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_process_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-common-action.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_save_bg_cron_processing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_save_bg_cron_processing() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-extensions.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_ext_save_extensions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_ext_save_extensions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-wpie-extensions.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpie_ext_save_extension_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpie_ext_save_extension_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/classes/import/extensions/local-upload/class-wpie-local-upload.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/classes/import/extensions/local-upload/class-wpie-local-upload.php
+++ b/includes/classes/import/extensions/local-upload/class-wpie-local-upload.php
@@ -138 +138 @@
+                                // FIX: use an allowlist; validate_file($in) and restrict to a known base dir
                                 $in = fopen( "php://input", "rb" );
```

---

```
======================================
Round Summary

Target:          wp-import-export-lite
Version:         3.9.32
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      $movefile = wp_handle_upload( $_FILES[ 'wpie_template_file' ], array( 'test_form
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
