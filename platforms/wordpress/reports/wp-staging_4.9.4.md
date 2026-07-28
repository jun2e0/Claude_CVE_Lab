# Vulnerability Scan Report — `wp-staging` v4.9.4

- Generated: 2026-07-28 12:58:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60048af8232eca0c728b47ea7fdce85ccd6736e4e705ecb1d63b938b83259f43`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `Backup/Ajax/Upload.php:188` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Backup/Ajax/Upload.php
+++ b/Backup/Ajax/Upload.php
@@ -188 +188 @@
+            // FIX: use an allowlist; validate_file($result) and restrict to a known base dir
             $result = file_put_contents($fullPath, file_get_contents($file['tmp_name']), FILE_APPEND);
```

### 🟠 PATH_TRAVERSAL — `Backup/Ajax/Upload.php:188` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/Backup/Ajax/Upload.php
+++ b/Backup/Ajax/Upload.php
@@ -188 +188 @@
+            // FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
             $result = file_put_contents($fullPath, file_get_contents($file['tmp_name']), FILE_APPEND);
```

### 🟠 LFI — `Framework/Performance/MemoryExhaust.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Framework/Performance/MemoryExhaust.php
+++ b/Framework/Performance/MemoryExhaust.php
@@ -82 +82 @@
+// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 $json = file_get_contents($exhaustLockFile);
```

### 🟠 OPEN_REDIRECT — `Frontend/LoginForm.php:85` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/Frontend/LoginForm.php
+++ b/Frontend/LoginForm.php
@@ -85 +85 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
             header('Location:' . $redirectUrl);
```

### 🟠 HEADER_INJECTION — `Frontend/LoginForm.php:85` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Frontend/LoginForm.php
+++ b/Frontend/LoginForm.php
@@ -85 +85 @@
+            // FIX: strip CR/LF and sanitize before header( $redirectUrl )
             header('Location:' . $redirectUrl);
```

### 🟠 LFI — `views/settings/main-settings.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/settings/main-settings.php
+++ b/views/settings/main-settings.php
@@ -69 +69 @@
+                    // FIX: use an allowlist; validate_file($activeTab) and restrict to a known base dir
                     require_once WPSTG_VIEWS_DIR . "pro/settings/tabs/" . $activeTab . ".php";
```

### 🟠 LFI — `views/settings/main-settings.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/settings/main-settings.php
+++ b/views/settings/main-settings.php
@@ -71 +71 @@
+                    // FIX: use an allowlist; validate_file($activeTab) and restrict to a known base dir
                     require_once WPSTG_VIEWS_DIR . "settings/tabs/" . $activeTab . ".php";
```

### 🟢 PATH_TRAVERSAL — `Backup/Ajax/Upload.php:221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/Backup/Ajax/Upload.php
+++ b/Backup/Ajax/Upload.php
@@ -221 +221 @@
+// FIX: sanitize_file_name( basename( $fullPath ) ) + base-dir containment check
 rename($fullPath, $originalPath);
```

### 🟢 PATH_TRAVERSAL — `Backup/Ajax/Upload.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/Backup/Ajax/Upload.php
+++ b/Backup/Ajax/Upload.php
@@ -226 +226 @@
+// FIX: sanitize_file_name( basename( $fullPath ) ) + base-dir containment check
 rename($fullPath, $this->backupsFinder->getBackupsDirectory() . $uniqueIdentifierSuffix . $resumableFilename);
```

### 🟢 PATH_TRAVERSAL — `Framework/Performance/MemoryExhaust.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/Framework/Performance/MemoryExhaust.php
+++ b/Framework/Performance/MemoryExhaust.php
@@ -83 +83 @@
+// FIX: sanitize_file_name( basename( $exhaustLockFile ) ) + base-dir containment check
 unlink($exhaustLockFile);
```

### 🟢 PATH_TRAVERSAL — `Framework/Utils/Cache/AbstractCache.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $newName)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/Framework/Utils/Cache/AbstractCache.php
+++ b/Framework/Utils/Cache/AbstractCache.php
@@ -83 +83 @@
+// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 if (!rename($this->filePath, $newFilePath)) {
```

### 🟢 LFI — `Framework/Utils/Cache/AbstractCache.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $newName)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/Framework/Utils/Cache/AbstractCache.php
+++ b/Framework/Utils/Cache/AbstractCache.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 debug_log(sprintf('Renaming cache file (%s) to (%s) failed', $this->filePath, $newFilePath));
```

### 🟢 PATH_TRAVERSAL — `wp-staging-error-handler.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/wp-staging-error-handler.php
+++ b/wp-staging-error-handler.php
@@ -53 +53 @@
+// FIX: sanitize_file_name( basename( $fileHandler ) ) + base-dir containment check
 fwrite($fileHandler, $message, 5 * MB_IN_BYTES);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Backend/Administrator.php:173` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstg_hide_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxHideRating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Backend/Administrator.php:174` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstg_hide_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxHideLaterRating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Backend/Administrator.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstg_hide_beta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxHideBeta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Backend/Administrator.php:184` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstg_restore_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxRestoreSettings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-staging
Version:         4.9.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 0
Root Cause:      $result = file_put_contents($fullPath, file_get_contents($file['tmp_name']), FIL
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
