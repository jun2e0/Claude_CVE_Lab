# Vulnerability Scan Report — `wp-ultimate-csv-importer` v8.1

- Generated: 2026-07-23 04:32:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ddd268dcb814365aa6cb7adc96652e2d447d378e3f723de55b01b21c407c787`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `uploadModules/DesktopUpload.php:300` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/uploadModules/DesktopUpload.php
+++ b/uploadModules/DesktopUpload.php
@@ -300 +300 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						if (move_uploaded_file($_FILES['csvFile']['tmp_name'], $path)) {
```

### 🟢 PATH_TRAVERSAL — `uploadModules/DesktopUpload.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/uploadModules/DesktopUpload.php
+++ b/uploadModules/DesktopUpload.php
@@ -342 +342 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 unlink($path);
```

### 🔵 FILE_UPLOAD — `MediaHandling.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/MediaHandling.php
+++ b/MediaHandling.php
@@ -111 +111 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			move_uploaded_file($_FILES['zipFile']['tmp_name'], $path);
```

### 🔵 FILE_UPLOAD — `uploadModules/DesktopUpload.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/uploadModules/DesktopUpload.php
+++ b/uploadModules/DesktopUpload.php
@@ -99 +99 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if(move_uploaded_file($_FILES['csvFile']['tmp_name'], $path)){
```

### 🟣 BROKEN_ACCESS_CONTROL — `InstallAddons.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:install_plugins`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax install() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `MediaHandling.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zip_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax zipImageUpload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `MediaHandling.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:image_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax imageOptions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `managerExtensions/LogManager.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:download_log`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax download_log() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `managerExtensions/LogManager.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:download_media_log`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax download_media_log() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `managerExtensions/LogManager.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:download_failed_log`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax download_failed_log() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `managerExtensions/LogManager.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_log`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_log() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `uploadModules/UrlUpload.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_csv_url`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upload_function() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `SingleImportExport.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/SingleImportExport.php
+++ b/SingleImportExport.php
@@ -86 +86 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if(move_uploaded_file($_FILES['file']['tmp_name'], $csv_file)){
```

---

```
======================================
Round Summary

Target:          wp-ultimate-csv-importer
Version:         8.1
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      if (move_uploaded_file($_FILES['csvFile']['tmp_name'], $path)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
