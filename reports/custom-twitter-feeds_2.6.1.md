# Vulnerability Scan Report — `custom-twitter-feeds` v2.6.1

- Generated: 2026-07-17 08:41:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5504d9879fff30146d27a09db86ee61e8f0e261336b3be6233eeedb85f31b14`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `custom-twitter-feed.php:496` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/custom-twitter-feed.php
+++ b/custom-twitter-feed.php
@@ -496 +496 @@
+// FIX: esc_html( $twitter_feed )   /* or esc_attr / wp_kses_post depending on context */
 echo $twitter_feed->getItemSetHtml( $is_pagination );
```

### 🟡 LFI — `inc/Admin/CTF_Support.php:760` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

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
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Support.php
+++ b/inc/Admin/CTF_Support.php
@@ -766 +766 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile( "/tmp/" . $filename );
```

### 🟡 SSRF — `inc/Admin/CTF_Upgrader.php:135` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Upgrader.php
+++ b/inc/Admin/CTF_Upgrader.php
@@ -135 +135 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $remote_request_args );
```

### 🟡 XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:309` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -309 +309 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo ctf_json_encode( $return );
```

### 🟡 XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -555 +555 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $return );
```

### 🟡 XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:598` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CTF_Feed_Saver_Manager.php
+++ b/inc/Builder/CTF_Feed_Saver_Manager.php
@@ -598 +598 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo ctf_json_encode( $return );
```

### 🔵 LFI — `inc/Admin/CTF_Global_Settings.php:416` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Global_Settings.php
+++ b/inc/Admin/CTF_Global_Settings.php
@@ -416 +416 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents( $_FILES["file"]["tmp_name"] );
```

### ⚪ HEADER_INJECTION — `inc/Admin/CTF_Global_Settings.php:463` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CTF_Global_Settings.php
+++ b/inc/Admin/CTF_Global_Settings.php
@@ -463 +463 @@
+		// FIX: strip CR/LF and sanitize before header( $filename )
 		header( 'Content-disposition: attachment; filename = "' . $filename . '";' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Admin_Notices.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_check_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_check_license() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CTF_Admin_Notices.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctf_dismiss_license_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ctf_dismiss_license_notice() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/Builder/CTF_Feed_Saver_Manager.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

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
Version:         2.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      echo $twitter_feed->getItemSetHtml( $is_pagination );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
