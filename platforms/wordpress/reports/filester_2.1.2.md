# Vulnerability Scan Report — `filester` v2.1.2

- Generated: 2026-07-31 02:11:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `252dc775082ef4ef4a47869d3489e57a87f2e1bd4ef521f3af1e2c5602f7b4d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 13 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/File_manager/lib/php/elFinder.class.php:4210` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -4210 +4210 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

## Cross-verified false positives

### ⚫ LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -203 +203 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
```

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

### ⚫ RCE — `includes/File_manager/lib/php/elFinder.class.php:1026` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $vars)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1026 +1026 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, $vars);
```

### ⚫ LFI — `includes/File_manager/lib/php/elFinder.class.php:1166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1166 +1166 @@
+// FIX: use an allowlist; validate_file($dstVolume) and restrict to a known base dir
 if ($dstVolume && ($_stat = $dstVolume->file($dst)) && !empty($_stat['phash'])) {
```

### ⚫ RCE — `includes/File_manager/lib/php/elFinder.class.php:1183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1183 +1183 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, array($cmd, &$args, $this, $dstVolume));
```

### ⚫ RCE — `includes/File_manager/lib/php/elFinder.class.php:1273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinder.class.php
+++ b/includes/File_manager/lib/php/elFinder.class.php
@@ -1273 +1273 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 if (call_user_func_array($handler, array($cmd, &$result, $args, $this, $dstVolume))) {
```

### ⚫ RCE — `includes/File_manager/lib/php/elFinderConnector.class.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinderConnector.class.php
+++ b/includes/File_manager/lib/php/elFinderConnector.class.php
@@ -160 +160 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 $this->output($this->elFinder->exec($cmd, $args));
```

### ⚫ LFI — `includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php
+++ b/includes/File_manager/lib/php/elFinderVolumeGoogleDrive.class.php
@@ -630 +630 @@
+// FIX: use an allowlist; validate_file($options['googleApiClient']) and restrict to a known base dir
 include_once $options['googleApiClient'];
```

### ⚫ LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($srcVol) and restrict to a known base dir
             if (($srcVol = $this->elfinder->getVolume($hash)) && ($file = $srcVol->file($hash))) {
```

### ⚫ SSRF — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -96 +96 @@
+                // FIX: wp_http_validate_url( $ch ) + host allowlist before the request
                 curl_setopt($ch, CURLOPT_URL, $conUrl . (strpos($conUrl, '?') !== false? '&' : '?') . 'cmd=editor&name=' . $this->myName . '&method=chk&args[target]=' . rawurlencode($hash) . $cdata);
```

### ⚫ LFI — `includes/File_manager/lib/php/editors/ZohoOffice/editor.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
+++ b/includes/File_manager/lib/php/editors/ZohoOffice/editor.php
@@ -219 +219 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             if ($file = $volume->file($hash)) {
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/File_manager/FileManager.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:selector_themes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax selectorThemes() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/File_manager/FileManager.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:njt_fs_save_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax njt_fs_save_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          filester
Version:         2.1.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 13
Root Cause:      echo $out;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
