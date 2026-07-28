# Vulnerability Scan Report — `wp-health` v2.26.0

- Generated: 2026-07-28 14:44:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `001919c4b9f5685e1737828f49cba4a6d587296ac3b15f6035f8ffe7c023f649`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `src/Controller/BackupV4/UploadModule.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/src/Controller/BackupV4/UploadModule.php
+++ b/src/Controller/BackupV4/UploadModule.php
@@ -22 +22 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (move_uploaded_file($_FILES['file']['tmp_name'], $destination)) {
```

### 🟠 LFI — `src/Services/MaintenanceMode.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Services/MaintenanceMode.php
+++ b/src/Services/MaintenanceMode.php
@@ -101 +101 @@
+			// FIX: use an allowlist; validate_file($wpum_body) and restrict to a known base dir
 			. '            $wpum_body = file_get_contents(\'php://input\');' . "\n"
```

### 🟡 SSRF — `src/Services/Provider/Compatibility/SecuPressEDDUpdater.php:281` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
+++ b/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
@@ -281 +281 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post($this->api_url, ['timeout' => 15, 'sslverify' => false, 'body' => $api_params]);
```

### 🟡 DESERIALIZE — `src/Services/Provider/Compatibility/SecuPressEDDUpdater.php:288` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
+++ b/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
@@ -288 +288 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize($version_info->sections);
```

### 🟡 XSS — `src/Services/Provider/Compatibility/SecuPressEDDUpdater.php:303` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
+++ b/src/Services/Provider/Compatibility/SecuPressEDDUpdater.php
@@ -303 +303 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

## Cross-verified false positives

### ⚫ LFI — `src/Core/Models/TraitPhpController.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Core/Models/TraitPhpController.php
+++ b/src/Core/Models/TraitPhpController.php
@@ -58 +58 @@
+            // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
             $data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `src/Core/UmbrellaRequest.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Core/UmbrellaRequest.php
+++ b/src/Core/UmbrellaRequest.php
@@ -270 +270 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = file_get_contents('php://input');
```

### ⚫ LFI — `wp-umbrella-request-functions.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wp-umbrella-request-functions.php
+++ b/wp-umbrella-request-functions.php
@@ -33 +33 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `backup-script/script.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/backup-script/script.php
+++ b/backup-script/script.php
@@ -113 +113 @@
+            // FIX: use an allowlist; validate_file($requestBody) and restrict to a known base dir
             $requestBody = file_get_contents('php://input');
```

### ⚫ XSS — `src/Core/Models/TraitPhpController.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Core/Models/TraitPhpController.php
+++ b/src/Core/Models/TraitPhpController.php
@@ -180 +180 @@
+        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode($data);
```

---

```
======================================
Round Summary

Target:          wp-health
Version:         2.26.0
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 5
Root Cause:      if (move_uploaded_file($_FILES['file']['tmp_name'], $destination)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
