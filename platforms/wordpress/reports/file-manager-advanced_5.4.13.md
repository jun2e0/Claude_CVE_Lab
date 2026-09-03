# Vulnerability Scan Report — `file-manager-advanced` v5.4.13

- Generated: 2026-09-03 22:28:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6427b8d3b4881bf2c83dd9709b565222ab01d7fde6be90721d3fae56d15bf3a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `application/library/php/editors/ZohoOffice/editor.php:243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/application/library/php/editors/ZohoOffice/editor.php
+++ b/application/library/php/editors/ZohoOffice/editor.php
@@ -243 +243 @@
+        // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
         $content = file_get_contents($tmpName);
```

### 🟡 XSS — `application/library/php/elFinder.class.php:4279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -4279 +4279 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟢 RCE — `application/library/php/elFinder.class.php:1033` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $vars)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -1033 +1033 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, $vars);
```

### 🟢 LFI — `application/library/php/elFinder.class.php:1173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -1173 +1173 @@
+// FIX: use an allowlist; validate_file($dstVolume) and restrict to a known base dir
 if ($dstVolume && ($_stat = $dstVolume->file($dst)) && !empty($_stat['phash'])) {
```

### 🟢 RCE — `application/library/php/elFinder.class.php:1190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -1190 +1190 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_res ) + allowlist
 $_res = call_user_func_array($handler, array($cmd, &$args, $this, $dstVolume));
```

### 🟢 RCE — `application/library/php/elFinder.class.php:1280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -1280 +1280 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 if (call_user_func_array($handler, array($cmd, &$result, $args, $this, $dstVolume))) {
```

### 🟢 RCE — `application/library/php/elFinderConnector.class.php:413` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinderConnector.class.php
+++ b/application/library/php/elFinderConnector.class.php
@@ -413 +413 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = $this->elFinder->exec($cmd, $args);
```

### 🟢 LFI — `application/library/php/elFinderVolumeGoogleDrive.class.php:630` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinderVolumeGoogleDrive.class.php
+++ b/application/library/php/elFinderVolumeGoogleDrive.class.php
@@ -630 +630 @@
+// FIX: use an allowlist; validate_file($options['googleApiClient']) and restrict to a known base dir
 include_once $options['googleApiClient'];
```

### ⚪ OPTIONS_WRITE — `application/rest-api/class-fma-controller.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/rest-api/class-fma-controller.php
+++ b/application/rest-api/class-fma-controller.php
@@ -103 +103 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( '_fma_banner_minimize', $action );
```

### 🟣 BROKEN_ACCESS_CONTROL — `application/class_fma_main.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fma_review_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fma_review_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `application/class_fma_elfinder_connector.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in output (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `application/library/php/elFinder.class.php:1889` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in zipdl (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `application/library/php/elFinder.class.php:3129` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in checkChunkedFile (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `application/svg-sanitizer/includes/phpunit/php-code-coverage/src/Report/Clover.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `application/svg-sanitizer/includes/phpunit/phpunit/src/TextUI/TestRunner.php:136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in doRun (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `application/class_fma_main.php:325` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=fma_hide_review_section, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `application/post-smtp-notice/recommend-post-smtp-base.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=fma_recommend_smtp_site_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `application/library/php/elFinderConnector.class.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinderConnector.class.php
+++ b/application/library/php/elFinderConnector.class.php
@@ -322 +322 @@
+        // FIX: use an allowlist; validate_file($src) and restrict to a known base dir
         if ((!$src || $maxInputVars) && $rawPostData = file_get_contents('php://input')) {
```

### ⚫ SSRF — `application/post-smtp-notice/recommend-post-smtp-admin-notice.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/application/post-smtp-notice/recommend-post-smtp-admin-notice.php
+++ b/application/post-smtp-notice/recommend-post-smtp-admin-notice.php
@@ -235 +235 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

### ⚫ SSRF — `application/post-smtp-notice/recommend-post-smtp-base.php:638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/post-smtp-notice/recommend-post-smtp-base.php
+++ b/application/post-smtp-notice/recommend-post-smtp-base.php
@@ -638 +638 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post("https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

---

```
======================================
Round Summary

Target:          file-manager-advanced
Version:         5.4.13
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 3
Root Cause:      $content = file_get_contents($tmpName);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
