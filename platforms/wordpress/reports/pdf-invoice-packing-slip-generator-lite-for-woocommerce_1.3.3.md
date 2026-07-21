# Vulnerability Scan Report — `pdf-invoice-packing-slip-generator-lite-for-woocommerce` v1.3.3

- Generated: 2026-07-18 01:56:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd096a6892d106b6ae60a74efd87f91f32fd7c68ae6a419768777a51bd5ef1b7`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/mpdf/mpdf/mpdf/data/out.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -50 +50 @@
+	// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 	$fd = fopen($path . $tempfilename, 'rb');
```

### 🟡 LFI — `admin/rtwcpiglw-class-woocommerce-pdf-invoice-generator-admin.php:331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/rtwcpiglw-class-woocommerce-pdf-invoice-generator-admin.php
+++ b/admin/rtwcpiglw-class-woocommerce-pdf-invoice-generator-admin.php
@@ -331 +331 @@
+// FIX: use an allowlist; validate_file($rtwcpiglw_file_url) and restrict to a known base dir
 readfile( $rtwcpiglw_file_url );
```

### 🟡 LFI — `public/rtwcpiglw-class-woocommerce-pdf-invoice-generator-public.php:81` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/rtwcpiglw-class-woocommerce-pdf-invoice-generator-public.php
+++ b/public/rtwcpiglw-class-woocommerce-pdf-invoice-generator-public.php
@@ -81 +81 @@
+// FIX: use an allowlist; validate_file($rtwcpiglw_file_url) and restrict to a known base dir
 readfile( $rtwcpiglw_file_url );
```

### ⚪ HEADER_INJECTION — `includes/mpdf/mpdf/mpdf/data/out.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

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
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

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
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mpdf/mpdf/mpdf/data/out.php
+++ b/includes/mpdf/mpdf/mpdf/data/out.php
@@ -53 +53 @@
+	// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 	unlink($path . $tempfilename);
```

---

```
======================================
Round Summary

Target:          pdf-invoice-packing-slip-generator-lite-for-woocommerce
Version:         1.3.3
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $fd = fopen($path . $tempfilename, 'rb');
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
