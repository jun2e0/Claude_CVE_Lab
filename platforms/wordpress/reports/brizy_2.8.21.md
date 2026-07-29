# Vulnerability Scan Report — `brizy` v2.8.21

- Generated: 2026-07-29 06:48:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9e949c854614ef04a1074d4809f97b819b5c9f446e80e2c7eaeecee4289e56f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `editor/forms/api.php:318` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -318 +318 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     $file = wp_handle_upload($uFile, $uploadOverrides);
```

### 🟡 FILE_UPLOAD — `admin/blocks/api.php:164` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/blocks/api.php
+++ b/admin/blocks/api.php
@@ -164 +164 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploadedFile = wp_handle_upload($file, ['test_form' => false]);
```

### 🟢 FILE_UPLOAD — `editor/forms/api.php:335` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -335 +335 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment, $file['file']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/feedback.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:brizy-dismiss-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin/blocks/api.php:638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/blocks/api.php
+++ b/admin/blocks/api.php
@@ -638 +638 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = file_get_contents("php://input");
```

### ⚫ LFI — `admin/cloud/api.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/cloud/api.php
+++ b/admin/cloud/api.php
@@ -76 +76 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/cloud/api.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/cloud/api.php
+++ b/admin/cloud/api.php
@@ -109 +109 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/cloud/api.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/cloud/api.php
+++ b/admin/cloud/api.php
@@ -159 +159 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( "php://input" );
```

### ⚫ OPEN_REDIRECT — `admin/main.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/main.php
+++ b/admin/main.php
@@ -445 +445 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
             wp_redirect( $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `admin/main.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/main.php
+++ b/admin/main.php
@@ -478 +478 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
             wp_redirect( $_SERVER['HTTP_REFERER'] );
```

### ⚫ LFI — `admin/rules/api.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/rules/api.php
+++ b/admin/rules/api.php
@@ -92 +92 @@
+		// FIX: use an allowlist; validate_file($ruleData) and restrict to a known base dir
 		$ruleData = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/rules/api.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/rules/api.php
+++ b/admin/rules/api.php
@@ -120 +120 @@
+		// FIX: use an allowlist; validate_file($ruleData) and restrict to a known base dir
 		$ruleData = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/rules/api.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/rules/api.php
+++ b/admin/rules/api.php
@@ -162 +162 @@
+		// FIX: use an allowlist; validate_file($rulesData) and restrict to a known base dir
 		$rulesData = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/rules/api.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/rules/api.php
+++ b/admin/rules/api.php
@@ -218 +218 @@
+		// FIX: use an allowlist; validate_file($rulesData) and restrict to a known base dir
 		$rulesData = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/symbols/api.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/symbols/api.php
+++ b/admin/symbols/api.php
@@ -84 +84 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( "php://input" );
```

### ⚫ LFI — `admin/symbols/api.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/symbols/api.php
+++ b/admin/symbols/api.php
@@ -110 +110 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( "php://input" );
```

### ⚫ LFI — `editor/accounts/api.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/accounts/api.php
+++ b/editor/accounts/api.php
@@ -116 +116 @@
+			// FIX: use an allowlist; validate_file($instance) and restrict to a known base dir
 			$instance = Brizy_Editor_Accounts_AbstractAccount::createFromJson( json_decode( file_get_contents( 'php://input' ) ) );
```

### ⚫ LFI — `editor/accounts/api.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/accounts/api.php
+++ b/editor/accounts/api.php
@@ -130 +130 @@
+			// FIX: use an allowlist; validate_file($instance) and restrict to a known base dir
 			$instance = Brizy_Editor_Accounts_AbstractAccount::createFromJson( json_decode( file_get_contents( 'php://input' ) ) );
```

### ⚫ LFI — `editor/forms/api.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -125 +125 @@
+            // FIX: use an allowlist; validate_file($instance) and restrict to a known base dir
             $instance = Brizy_Editor_Forms_Form::createFromJson(json_decode(file_get_contents('php://input')));
```

### ⚫ LFI — `editor/forms/api.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -149 +149 @@
+            // FIX: use an allowlist; validate_file($form_json) and restrict to a known base dir
             $form_json = json_decode(file_get_contents('php://input'));
```

### ⚫ LFI — `editor/forms/api.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -372 +372 @@
+            // FIX: use an allowlist; validate_file($integration) and restrict to a known base dir
             $integration = Brizy_Editor_Forms_AbstractIntegration::createInstanceFromJson(json_decode(file_get_contents('php://input')));
```

### ⚫ LFI — `editor/forms/api.php:435` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/editor/forms/api.php
+++ b/editor/forms/api.php
@@ -435 +435 @@
+        // FIX: use an allowlist; validate_file($integration) and restrict to a known base dir
         $integration = Brizy_Editor_Forms_AbstractIntegration::createInstanceFromJson(json_decode(file_get_contents('php://input')));
```

---

```
======================================
Round Summary

Target:          brizy
Version:         2.8.21
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 18
Root Cause:      $file = wp_handle_upload($uFile, $uploadOverrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
