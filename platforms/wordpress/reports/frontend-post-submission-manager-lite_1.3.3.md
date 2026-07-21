# Vulnerability Scan Report — `frontend-post-submission-manager-lite` v1.3.3

- Generated: 2026-07-19 07:52:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `453e34a501e1c15823967680da73ec9fea7d731f852684c1fb94f80f9f06e4ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/classes/class-fpsml-fileuploader.php:16` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-fpsml-fileuploader.php
+++ b/includes/classes/class-fpsml-fileuploader.php
@@ -16 +16 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             $input = fopen("php://input", "r");
```

### 🟠 FILE_UPLOAD — `includes/classes/class-fpsml-fileuploader.php:57` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-fpsml-fileuploader.php
+++ b/includes/classes/class-fpsml-fileuploader.php
@@ -57 +57 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if (!move_uploaded_file($_FILES['qqfile']['tmp_name'], $path)) {
```

### 🟡 DESERIALIZE — `includes/classes/class-fpsml-ajax.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-fpsml-ajax.php
+++ b/includes/classes/class-fpsml-ajax.php
@@ -44 +44 @@
+// FIX: json_decode($form_details) OR unserialize($form_details, ['allowed_classes' => false])
 $form_details = maybe_unserialize($form_row->form_details);
```

### 🟡 DESERIALIZE — `includes/classes/class-fpsml-shortcode.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-fpsml-shortcode.php
+++ b/includes/classes/class-fpsml-shortcode.php
@@ -174 +174 @@
+// FIX: json_decode($form_details) OR unserialize($form_details, ['allowed_classes' => false])
 $form_details = maybe_unserialize($form_row->form_details);
```

### 🟡 DESERIALIZE — `includes/cores/ajax-process-form.php:15` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/cores/ajax-process-form.php
+++ b/includes/cores/ajax-process-form.php
@@ -15 +15 @@
+// FIX: json_decode($form_details) OR unserialize($form_details, ['allowed_classes' => false])
 $form_details = maybe_unserialize($form_row->form_details);
```

### 🟡 DESERIALIZE — `includes/views/backend/forms/form-edit.php:13` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/views/backend/forms/form-edit.php
+++ b/includes/views/backend/forms/form-edit.php
@@ -13 +13 @@
+// FIX: json_decode($form_details) OR unserialize($form_details, ['allowed_classes' => false])
 $form_details = maybe_unserialize($form_details);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-fpsml-ajax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fpsml_file_upload_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax file_upload_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          frontend-post-submission-manager-lite
Version:         1.3.3
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $input = fopen("php://input", "r");
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
