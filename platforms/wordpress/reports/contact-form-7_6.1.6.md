# Vulnerability Scan Report — `contact-form-7` v6.1.6

- Generated: 2026-07-19 02:52:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e52abafe8b5fbe900b9243c80b5b68b5a61f609626d29754b88eea93d162b08e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `includes/file.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/file.php
+++ b/includes/file.php
@@ -76 +76 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( false === @move_uploaded_file( $tmp_name, $new_file ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/welcome-panel.php:207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcf7-update-welcome-panel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax wpcf7_admin_ajax_welcome_panel() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          contact-form-7
Version:         6.1.6
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( false === @move_uploaded_file( $tmp_name, $new_file ) ) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
