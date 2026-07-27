# Vulnerability Scan Report — `backup-backup` v2.1.6

- Generated: 2026-07-27 04:46:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `afc53d60a43aca61fa3caf956055bb3839c24667901807d042c3bdfa58453ba0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/initializer.php:1379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/initializer.php
+++ b/includes/initializer.php
@@ -1379 +1379 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = @fopen($file, 'rb');
```

### 🟡 LFI — `includes/initializer.php:1557` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/initializer.php
+++ b/includes/initializer.php
@@ -1557 +1557 @@
+// FIX: use an allowlist; validate_file($get_is_uncensored) and restrict to a known base dir
 if (isset($get_is_uncensored) && $get_is_uncensored && current_user_can('administrator')) readfile($file);
```

### 🟢 PATH_TRAVERSAL — `includes/ajax.php:3064` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -3064 +3064 @@
+// FIX: sanitize_file_name( basename( $autologin_file ) ) + base-dir containment check
 file_put_contents($autologin_file, $autoLoginMD);
```

### 🟢 PATH_TRAVERSAL — `includes/ajax.php:3086` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -3086 +3086 @@
+// FIX: sanitize_file_name( basename( $autologin_file ) ) + base-dir containment check
 file_put_contents($autologin_file, $autoLoginMD);
```

### 🟢 PATH_TRAVERSAL — `includes/ajax.php:3284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -3284 +3284 @@
+// FIX: sanitize_file_name( basename( $autologin_file ) ) + base-dir containment check
 file_put_contents($autologin_file, $autoLoginMD);
```

### ⚪ FILE_UPLOAD — `includes/uploader/chunks.php:94` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/uploader/chunks.php
+++ b/includes/uploader/chunks.php
@@ -94 +94 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     if (!move_uploaded_file($file['tmp_name'], $newfile)) {
```

### ⚪ LFI — `includes/uploader/chunks.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/uploader/chunks.php
+++ b/includes/uploader/chunks.php
@@ -113 +113 @@
+      // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
       $content = file_get_contents($file['tmp_name']);
```

## Cross-verified false positives

### ⚫ LFI — `includes/offline.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/offline.php
+++ b/includes/offline.php
@@ -122 +122 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          backup-backup
Version:         2.1.6
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $fp = @fopen($file, 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
