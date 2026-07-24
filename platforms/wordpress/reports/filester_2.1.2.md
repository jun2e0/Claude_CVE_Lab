# Vulnerability Scan Report — `filester` v2.1.2

- Generated: 2026-07-24 14:06:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `252dc775082ef4ef4a47869d3489e57a87f2e1bd4ef521f3af1e2c5602f7b4d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:203` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -203 +203 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
```

### 🟢 RCE — `includes/File_manager/lib/php/elFinder.class.php:1026` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $vars)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1026 +1026 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, $vars);
```

### 🟢 LFI — `includes/File_manager/lib/php/elFinder.class.php:1166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1166 +1166 @@
+// FIX: use an allowlist; validate_file($dstVolume) and restrict to a known base dir
 if ($dstVolume && ($_stat = $dstVolume->file($dst)) && !empty($_stat['phash'])) {
```

### 🟢 RCE — `includes/File_manager/lib/php/elFinder.class.php:1183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1183 +1183 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, array($cmd, &$args, $this, $dstVolume));
```

### 🟢 RCE — `includes/File_manager/lib/php/elFinder.class.php:1273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1273 +1273 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 if (call_user_func_array($handler, array($cmd, &$result, $args, $this, $dstVolume))) {
```

### 🟢 RCE — `includes/File_manager/lib/php/elFinderConnector.class.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinderConnector.class.php
+++ b/includes/File_manager/lib/php/elFinderConnector.class.php
@@ -160 +160 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 $this->output($this->elFinder->exec($cmd, $args));
```

### 🟢 LFI — `includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php:630` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php
+++ b/includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php
@@ -630 +630 @@
+// FIX: use an allowlist; validate_file($options['googleApiClient']) and restrict to a known base dir
 include_once $options['googleApiClient'];
```

### ⚪ LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($srcVol) and restrict to a known base dir
             if (($srcVol = $this->elfinder->getVolume($hash)) && ($file = $srcVol->file($hash))) {
```

### ⚪ LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -219 +219 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             if ($file = $volume->file($hash)) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/File_manager/FileManager.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:selector_themes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax selectorThemes() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/File_manager/FileManager.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_fs_save_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax njt_fs_save_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/File_manager/lib/php/elFinderConnector.class.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinderConnector.class.php
+++ b/includes/File_manager/lib/php/elFinderConnector.class.php
@@ -76 +76 @@
+        // FIX: use an allowlist; validate_file($src) and restrict to a known base dir
         if ((!$src || $maxInputVars) && $rawPostData = file_get_contents('php://input')) {
```

---

```
======================================
Round Summary

Target:          filester
Version:         2.1.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
