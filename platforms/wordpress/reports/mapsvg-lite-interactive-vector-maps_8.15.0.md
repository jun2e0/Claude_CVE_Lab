# Vulnerability Scan Report — `mapsvg-lite-interactive-vector-maps` v8.15.0

- Generated: 2026-07-18 13:38:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b2a55c4a53aa4d800a2e0812149e340fc73ce9d737dc167f2883b0ac164abbb`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `php/Domain/DownloadSvg/download.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Domain/DownloadSvg/download.php
+++ b/php/Domain/DownloadSvg/download.php
@@ -9 +9 @@
+// FIX: strip CR/LF and sanitize before header( $_POST['svg_title'] )
 header("Content-Disposition: attachment; filename=".$_POST['svg_title'].".svg");
```

### ⚪ XSS — `php/Domain/DownloadSvg/download.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Domain/DownloadSvg/download.php
+++ b/php/Domain/DownloadSvg/download.php
@@ -10 +10 @@
+// FIX: esc_html( $_POST['svg_file'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $_POST['svg_file'];
```

### ⚪ OPEN_REDIRECT — `php/Router.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Router.php
+++ b/php/Router.php
@@ -31 +31 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/shortcode/' . rawurlencode($legacy)), 301);
```

### ⚪ OPEN_REDIRECT — `php/Router.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Router.php
+++ b/php/Router.php
@@ -36 +36 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/post/' . rawurlencode($legacy)), 301);
```

### ⚪ HEADER_INJECTION — `trunk/php/Domain/DownloadSvg/download.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/DownloadSvg/download.php
+++ b/trunk/php/Domain/DownloadSvg/download.php
@@ -9 +9 @@
+// FIX: strip CR/LF and sanitize before header( $_POST['svg_title'] )
 header("Content-Disposition: attachment; filename=".$_POST['svg_title'].".svg");
```

### ⚪ XSS — `trunk/php/Domain/DownloadSvg/download.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/DownloadSvg/download.php
+++ b/trunk/php/Domain/DownloadSvg/download.php
@@ -10 +10 @@
+// FIX: esc_html( $_POST['svg_file'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $_POST['svg_file'];
```

### ⚪ OPEN_REDIRECT — `trunk/php/Router.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Router.php
+++ b/trunk/php/Router.php
@@ -31 +31 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/shortcode/' . rawurlencode($legacy)), 301);
```

### ⚪ OPEN_REDIRECT — `trunk/php/Router.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Router.php
+++ b/trunk/php/Router.php
@@ -36 +36 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/post/' . rawurlencode($legacy)), 301);
```

## Cross-verified false positives

### ⚫ XSS — `php/Domain/Shortcode/blank-template.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Domain/Shortcode/blank-template.php
+++ b/php/Domain/Shortcode/blank-template.php
@@ -2 +2 @@
+    // FIX: esc_html( $_GET['mapsvg_shortcode_inline'] )   /* or esc_attr / wp_kses_post depending on context */
     echo do_shortcode(sanitize_text_field(wp_unslash($_GET['mapsvg_shortcode_inline']))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
```

### ⚫ XSS — `trunk/php/Domain/Shortcode/blank-template.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/Shortcode/blank-template.php
+++ b/trunk/php/Domain/Shortcode/blank-template.php
@@ -2 +2 @@
+    // FIX: esc_html( $_GET['mapsvg_shortcode_inline'] )   /* or esc_attr / wp_kses_post depending on context */
     echo do_shortcode(sanitize_text_field(wp_unslash($_GET['mapsvg_shortcode_inline']))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
```

---

```
======================================
Round Summary

Target:          mapsvg-lite-interactive-vector-maps
Version:         8.15.0
Finding:         header_injection via header
Status:          needs_review
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      header("Content-Disposition: attachment; filename=".$_POST['svg_title'].".svg");
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
