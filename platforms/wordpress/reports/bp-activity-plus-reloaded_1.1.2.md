# Vulnerability Scan Report — `bp-activity-plus-reloaded` v1.1.2

- Generated: 2026-08-17 04:04:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02da6b11aac1b4487b24e33d6324483bf9a0917fa860c2544d8841ce902e0eb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `lib/external/file_uploader.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/lib/external/file_uploader.php
+++ b/lib/external/file_uploader.php
@@ -53 +53 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if(!move_uploaded_file($_FILES['qqfile']['tmp_name'], $path)){
```

### 🟢 LFI — `src/handlers/class-bpapr-activity-update-handler.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/handlers/class-bpapr-activity-update-handler.php
+++ b/src/handlers/class-bpapr-activity-update-handler.php
@@ -69 +69 @@
+// FIX: use an allowlist; validate_file($activity_id) and restrict to a known base dir
 if ( bp_has_activities( 'include=' . $activity_id ) ) {
```

### 🔵 OPTIONS_WRITE — `src/admin/class-bpapr-admin.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/admin/class-bpapr-admin.php
+++ b/src/admin/class-bpapr-admin.php
@@ -136 +136 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'bpfb', $raw );
```

### 🔶 FILE_UPLOAD — `lib/class-bpapr-group-documents.php:171` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in move (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/external/file_uploader.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/class-bpapr-group-documents.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_preview_document is [NO-GUARD | HIGH] with guard=wp_ajax_bpfb_preview_document and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/class-bpapr-group-documents.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_remove_temp_documents is [NO-GUARD | HIGH] with guard=wp_ajax_bpfb_remove_temp_documents and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/handlers/class-bpapr-preview-handler.php:172` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_preview_photo is [NO-GUARD | HIGH] with guard=wp_ajax_bpfb_preview_photo and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/handlers/class-bpapr-preview-handler.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_remove_temp_images is [NO-GUARD | HIGH] with guard=wp_ajax_bpfb_remove_temp_images and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `lib/external/file_uploader.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/lib/external/file_uploader.php
+++ b/lib/external/file_uploader.php
@@ -15 +15 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = fopen("php://input", "r");
```

### ⚫ XSS — `src/handlers/class-bpapr-preview-handler.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/handlers/class-bpapr-preview-handler.php
+++ b/src/handlers/class-bpapr-preview-handler.php
@@ -198 +198 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $data );
```

---

```
======================================
Round Summary

Target:          bp-activity-plus-reloaded
Version:         1.1.2
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      if(!move_uploaded_file($_FILES['qqfile']['tmp_name'], $path)){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
