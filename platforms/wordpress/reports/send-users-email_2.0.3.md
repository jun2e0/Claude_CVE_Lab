# Vulnerability Scan Report — `send-users-email` v2.0.3

- Generated: 2026-08-03 10:09:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3eadd88eac71dd45acdb464ed9fb7e646705cb2fdacfd9533daf5971d4963a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/class-send-users-email-admin.php:423` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-send-users-email-admin.php
+++ b/admin/class-send-users-email-admin.php
@@ -423 +423 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'admin_notification_message', sanitize_text_field( $_POST['message'] ) );
```

### 🟢 OPEN_REDIRECT — `includes/class-external-list.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-external-list.php
+++ b/includes/class-external-list.php
@@ -178 +178 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $errors, home_url() ) )
 wp_redirect(add_query_arg(['page' => 'send-users-email-external-lists', 'errors' => $errors], admin_url('admin.php')));
```

### 🟢 FILE_UPLOAD — `includes/class-import-csv.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $request_file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-import-csv.php
+++ b/includes/class-import-csv.php
@@ -45 +45 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 move_uploaded_file($file['tmp_name'], $target_path);
```

### 🟢 LFI — `includes/class-import-csv.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-import-csv.php
+++ b/includes/class-import-csv.php
@@ -83 +83 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen($file_path, 'r');
```

### 🔵 LFI — `admin/class-send-users-email-admin.php:587` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-send-users-email-admin.php
+++ b/admin/class-send-users-email-admin.php
@@ -587 +587 @@
+                        // FIX: use an allowlist; validate_file($users) and restrict to a known base dir
                         'include' => $users,
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-external-list.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-external-list.php
+++ b/includes/class-external-list.php
@@ -192 +192 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $errors, home_url() ) )
 wp_redirect(add_query_arg(['page' => 'send-users-email-external-lists', 'errors' => $errors], admin_url('admin.php')));
```

### ⚫ XSS — `admin/partials/external-lists/dashboard.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/external-lists/dashboard.php
+++ b/admin/partials/external-lists/dashboard.php
@@ -41 +41 @@
+                            // FIX: esc_html( $_GET['duplicate_rows'] )   /* or esc_attr / wp_kses_post depending on context */
                             printf( esc_html__( '%d duplicate rows were found and skipped during import.', 'send-users-email' ), intval( $_GET['duplicate_rows'] ) );
```

---

```
======================================
Round Summary

Target:          send-users-email
Version:         2.0.3
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      update_option( 'admin_notification_message', sanitize_text_field( $_POST['messag
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
