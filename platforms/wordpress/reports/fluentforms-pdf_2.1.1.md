# Vulnerability Scan Report — `fluentforms-pdf` v2.1.1

- Generated: 2026-07-24 07:23:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `293812c6b01171945039c8a02da485a4fcef8003c21fec7dd0d776d32fd25dda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `vendor-prefixed/mpdf/mpdf/data/out.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/mpdf/mpdf/data/out.php
+++ b/vendor-prefixed/mpdf/mpdf/data/out.php
@@ -19 +19 @@
+			// FIX: strip CR/LF and sanitize before header( $name )
 			header('Content-disposition: inline; filename="' . $name . '"');
```

### ⚪ HEADER_INJECTION — `vendor-prefixed/mpdf/mpdf/data/out.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/mpdf/mpdf/data/out.php
+++ b/vendor-prefixed/mpdf/mpdf/data/out.php
@@ -41 +41 @@
+		// FIX: strip CR/LF and sanitize before header( $name )
 		header('Content-disposition: attachment; filename="' . $name . '"');
```

### ⚪ LFI — `vendor-prefixed/mpdf/mpdf/data/out.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/mpdf/mpdf/data/out.php
+++ b/vendor-prefixed/mpdf/mpdf/data/out.php
@@ -50 +50 @@
+	// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 	$fd = fopen($path . $tempfilename, 'rb');
```

### ⚪ PATH_TRAVERSAL — `vendor-prefixed/mpdf/mpdf/data/out.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/mpdf/mpdf/data/out.php
+++ b/vendor-prefixed/mpdf/mpdf/data/out.php
@@ -53 +53 @@
+	// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 	unlink($path . $tempfilename);
```

---

```
======================================
Round Summary

Target:          fluentforms-pdf
Version:         2.1.1
Finding:         header_injection via header
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      header('Content-disposition: inline; filename="' . $name . '"');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
