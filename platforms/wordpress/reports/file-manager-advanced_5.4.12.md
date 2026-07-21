# Vulnerability Scan Report — `file-manager-advanced` v5.4.12

- Generated: 2026-07-17 08:41:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a8c320ecac40398b7f84475a22fa9d0472697a70d06dea7352865b044cf008b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `application/library/php/elFinder.class.php:4248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinder.class.php
+++ b/application/library/php/elFinder.class.php
@@ -4248 +4248 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 SSRF — `application/post-smtp-notice/recommend-post-smtp-base.php:638` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/post-smtp-notice/recommend-post-smtp-base.php
+++ b/application/post-smtp-notice/recommend-post-smtp-base.php
@@ -638 +638 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post("https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

### ⚪ LFI — `application/library/php/editors/ZohoOffice/editor.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/library/php/editors/ZohoOffice/editor.php
+++ b/application/library/php/editors/ZohoOffice/editor.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($srcVol) and restrict to a known base dir
             if (($srcVol = $this->elfinder->getVolume($hash)) && ($file = $srcVol->file($hash))) {
```

### ⚪ LFI — `application/library/php/editors/ZohoOffice/editor.php:203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/library/php/editors/ZohoOffice/editor.php
+++ b/application/library/php/editors/ZohoOffice/editor.php
@@ -203 +203 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
```

### ⚪ LFI — `application/library/php/editors/ZohoOffice/editor.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/library/php/editors/ZohoOffice/editor.php
+++ b/application/library/php/editors/ZohoOffice/editor.php
@@ -219 +219 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             if ($file = $volume->file($hash)) {
```

### ⚪ LFI — `application/library/php/elFinderConnector.class.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/library/php/elFinderConnector.class.php
+++ b/application/library/php/elFinderConnector.class.php
@@ -76 +76 @@
+        // FIX: use an allowlist; validate_file($src) and restrict to a known base dir
         if ((!$src || $maxInputVars) && $rawPostData = file_get_contents('php://input')) {
```

### ⚪ SSRF — `application/post-smtp-notice/recommend-post-smtp-admin-notice.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/post-smtp-notice/recommend-post-smtp-admin-notice.php
+++ b/application/post-smtp-notice/recommend-post-smtp-admin-notice.php
@@ -235 +235 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

---

```
======================================
Round Summary

Target:          file-manager-advanced
Version:         5.4.12
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo $out;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
