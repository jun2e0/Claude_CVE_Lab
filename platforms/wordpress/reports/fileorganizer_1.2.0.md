# Vulnerability Scan Report — `fileorganizer` v1.2.0

- Generated: 2026-07-29 07:07:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d052a2224aa906cc06fb5cd3fc12794ab41caac7e064d19fe940b9cbe34d887`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `manager/php/editors/ZohoOffice/editor.php:203` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/manager/php/editors/ZohoOffice/editor.php
+++ b/manager/php/editors/ZohoOffice/editor.php
@@ -203 +203 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
```

### 🟡 XSS — `manager/php/elFinder.class.php:4248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinder.class.php
+++ b/manager/php/elFinder.class.php
@@ -4248 +4248 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟢 RCE — `manager/php/elFinder.class.php:1026` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $vars)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinder.class.php
+++ b/manager/php/elFinder.class.php
@@ -1026 +1026 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, $vars);
```

### 🟢 LFI — `manager/php/elFinder.class.php:1166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinder.class.php
+++ b/manager/php/elFinder.class.php
@@ -1166 +1166 @@
+// FIX: use an allowlist; validate_file($dstVolume) and restrict to a known base dir
 if ($dstVolume && ($_stat = $dstVolume->file($dst)) && !empty($_stat['phash'])) {
```

### 🟢 RCE — `manager/php/elFinder.class.php:1183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinder.class.php
+++ b/manager/php/elFinder.class.php
@@ -1183 +1183 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, array($cmd, &$args, $this, $dstVolume));
```

### 🟢 RCE — `manager/php/elFinder.class.php:1273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinder.class.php
+++ b/manager/php/elFinder.class.php
@@ -1273 +1273 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 if (call_user_func_array($handler, array($cmd, &$result, $args, $this, $dstVolume))) {
```

### 🟢 RCE — `manager/php/elFinderConnector.class.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinderConnector.class.php
+++ b/manager/php/elFinderConnector.class.php
@@ -160 +160 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 $this->output($this->elFinder->exec($cmd, $args));
```

### 🟢 LFI — `manager/php/elFinderVolumeGoogleDrive.class.php:630` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinderVolumeGoogleDrive.class.php
+++ b/manager/php/elFinderVolumeGoogleDrive.class.php
@@ -630 +630 @@
+// FIX: use an allowlist; validate_file($options['googleApiClient']) and restrict to a known base dir
 include_once $options['googleApiClient'];
```

### ⚪ LFI — `manager/php/editors/ZohoOffice/editor.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/manager/php/editors/ZohoOffice/editor.php
+++ b/manager/php/editors/ZohoOffice/editor.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($srcVol) and restrict to a known base dir
             if (($srcVol = $this->elfinder->getVolume($hash)) && ($file = $srcVol->file($hash))) {
```

### ⚪ LFI — `manager/php/editors/ZohoOffice/editor.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/manager/php/editors/ZohoOffice/editor.php
+++ b/manager/php/editors/ZohoOffice/editor.php
@@ -219 +219 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             if ($file = $volume->file($hash)) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:307` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fileorganizer_hide_promo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax fileorganizer_hide_promo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `manager/php/elFinderConnector.class.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/manager/php/elFinderConnector.class.php
+++ b/manager/php/elFinderConnector.class.php
@@ -76 +76 @@
+        // FIX: use an allowlist; validate_file($src) and restrict to a known base dir
         if ((!$src || $maxInputVars) && $rawPostData = file_get_contents('php://input')) {
```

### ⚫ SSRF — `manager/php/editors/ZohoOffice/editor.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/manager/php/editors/ZohoOffice/editor.php
+++ b/manager/php/editors/ZohoOffice/editor.php
@@ -96 +96 @@
+                // FIX: wp_http_validate_url( $ch ) + host allowlist before the request
                 curl_setopt($ch, CURLOPT_URL, $conUrl . (strpos($conUrl, '?') !== false? '&' : '?') . 'cmd=editor&name=' . $this->myName . '&method=chk&args[target]=' . rawurlencode($hash) . $cdata);
```

---

```
======================================
Round Summary

Target:          fileorganizer
Version:         1.2.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
