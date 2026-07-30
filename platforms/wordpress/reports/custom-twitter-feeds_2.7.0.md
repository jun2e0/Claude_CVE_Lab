# Vulnerability Scan Report — `custom-twitter-feeds` v2.7.0

- Generated: 2026-07-30 01:24:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43651506e6d32563b4171bc3d7af451b8f7d9521e33f3e7bcdd1901254754799`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `custom-twitter-feed.php:501` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/custom-twitter-feed.php
+++ b/custom-twitter-feed.php
@@ -501 +501 @@
+// FIX: esc_html( $twitter_feed )   /* or esc_attr / wp_kses_post depending on context */
 echo $twitter_feed->getItemSetHtml( $is_pagination );
```

### 🟡 LFI — `inc/Admin/CTF_Support.php:760` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Support.php
+++ b/inc/Admin/CTF_Support.php
@@ -760 +760 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen( '/tmp/' . $filename, 'w' );
```

### 🟡 LFI — `inc/Admin/CTF_Support.php:766` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Support.php
+++ b/inc/Admin/CTF_Support.php
@@ -766 +766 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile( "/tmp/" . $filename );
```

### 🟡 XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:309` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -309 +309 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo ctf_json_encode( $return );
```

### 🟡 XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:598` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -598 +598 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo ctf_json_encode( $return );
```

### 🟢 XSS — `custom-twitter-feed.php:945` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/custom-twitter-feed.php
+++ b/custom-twitter-feed.php
@@ -945 +945 @@
+// FIX: esc_html( $ctf_custom_js )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo "window.ctf_custom_js = function($){" . stripslashes( $ctf_custom_js ) . "}\r\n"; ?>
```

### 🟢 XSS — `custom-twitter-feed.php:963` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/custom-twitter-feed.php
+++ b/custom-twitter-feed.php
@@ -963 +963 @@
+// FIX: esc_html( $ctf_custom_css )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo stripslashes( $ctf_custom_css ) . "\r\n"; ?>
```

### 🟢 XSS — `inc/CtfAdmin.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/CtfAdmin.php
+++ b/inc/CtfAdmin.php
@@ -111 +111 @@
+// FIX: esc_html( $option_checked )   /* or esc_attr / wp_kses_post depending on context */
 <input name="<?php echo 'ctf_options'.'[have_own_tokens]'; ?>" id="ctf_have_own_tokens" type="checkbox" <?php if ( $option_checked ) echo "checked"; ?> />
```

### 🔵 LFI — `inc/Admin/CTF_Global_Settings.php:424` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Global_Settings.php
+++ b/inc/Admin/CTF_Global_Settings.php
@@ -424 +424 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents( $_FILES["file"]["tmp_name"] );
```

### ⚪ HEADER_INJECTION — `inc/Admin/CTF_Global_Settings.php:471` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Global_Settings.php
+++ b/inc/Admin/CTF_Global_Settings.php
@@ -471 +471 @@
+		// FIX: strip CR/LF and sanitize before header( $filename )
 		header( 'Content-disposition: attachment; filename = "' . $filename . '";' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Admin_Notices.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_check_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_check_license() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Admin_Notices.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_dismiss_license_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_dismiss_license_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Global_Settings.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_export_settings_json`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_export_settings_json() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Support.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_export_settings_json`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_export_settings_json() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/Admin/CTF_Upgrader.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Upgrader.php
+++ b/inc/Admin/CTF_Upgrader.php
@@ -135 +135 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $remote_request_args );
```

### ⚫ XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -555 +555 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $return );
```

### ⚫ XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -428 +428 @@
+			// FIX: esc_html( $_POST['feed_json'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode( CTF_Feed_Saver_Manager::import_feed( stripslashes( $_POST['feed_json'] ) ) );
```

---

```
======================================
Round Summary

Target:          custom-twitter-feeds
Version:         2.7.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 3
Root Cause:      echo $twitter_feed->getItemSetHtml( $is_pagination );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
