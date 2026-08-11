# Vulnerability Scan Report — `pdf-generator-addon-for-elementor-page-builder` v2.2.0

- Generated: 2026-08-11 05:33:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ef61485bfe14865c9cab7f55f1eddd497b761ff9928b2b936373d9905e454574`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/mpdf/mpdf/mpdf/data/out.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -50 +50 @@
+	// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 	$fd = fopen($path . $tempfilename, 'rb');
```

### 🟡 LFI — `public/class-pdf-generator-addon-for-elementor-page-builder-public.php:283` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-pdf-generator-addon-for-elementor-page-builder-public.php
+++ b/public/class-pdf-generator-addon-for-elementor-page-builder-public.php
@@ -283 +283 @@
+// FIX: use an allowlist; validate_file($rtw_postcss_one) and restrict to a known base dir
 $rtw_postcss_one = file_get_contents($this->rtw_post_css_file_path);
```

### ⚪ HEADER_INJECTION — `includes/mpdf/mpdf/mpdf/data/out.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -19 +19 @@
+			// FIX: strip CR/LF and sanitize before header( $name )
 			header('Content-disposition: inline; filename="' . $name . '"');
```

### ⚪ HEADER_INJECTION — `includes/mpdf/mpdf/mpdf/data/out.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -41 +41 @@
+		// FIX: strip CR/LF and sanitize before header( $name )
 		header('Content-disposition: attachment; filename="' . $name . '"');
```

### ⚪ PATH_TRAVERSAL — `includes/mpdf/mpdf/mpdf/data/out.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -53 +53 @@
+	// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 	unlink($path . $tempfilename);
```

### ⚪ FILE_DELETE — `includes/mpdf/mpdf/mpdf/data/out.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -53 +53 @@
+	// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 	unlink($path . $tempfilename);
```

### 🔶 FILE_UPLOAD — `includes/mpdf/mpdf/mpdf/src/Mpdf.php:9341` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in Output (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/mpdf/mpdf/mpdf/src/Mpdf.php:26947` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in OverWrite (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `public/class-pdf-generator-addon-for-elementor-page-builder-public.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-pdf-generator-addon-for-elementor-page-builder-public.php
+++ b/public/class-pdf-generator-addon-for-elementor-page-builder-public.php
@@ -287 +287 @@
+// FIX: wp_http_validate_url( $rtw_cs ) + host allowlist before the request
 curl_setopt($rtw_cs, CURLOPT_URL, $this->rtw_post_css_file_path);
```

---

```
======================================
Round Summary

Target:          pdf-generator-addon-for-elementor-page-builder
Version:         2.2.0
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $fd = fopen($path . $tempfilename, 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
