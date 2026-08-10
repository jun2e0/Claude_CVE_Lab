# Vulnerability Scan Report — `dk-pdf` v2.3.1

- Generated: 2026-08-10 05:16:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d36764d93dfaceb957e8af47e9323586f4d0c0dfe783da3fcaf5e0e1026ba36c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/packages/data/out.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lib/packages/data/out.php
+++ b/lib/packages/data/out.php
@@ -50 +50 @@
+	// FIX: use an allowlist; validate_file($fd) and restrict to a known base dir
 	$fd = fopen($path . $tempfilename, 'rb');
```

### ⚪ HEADER_INJECTION — `lib/packages/data/out.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/packages/data/out.php
+++ b/lib/packages/data/out.php
@@ -19 +19 @@
+			// FIX: strip CR/LF and sanitize before header( $name )
 			header('Content-disposition: inline; filename="' . $name . '"');
```

### ⚪ HEADER_INJECTION — `lib/packages/data/out.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/packages/data/out.php
+++ b/lib/packages/data/out.php
@@ -41 +41 @@
+		// FIX: strip CR/LF and sanitize before header( $name )
 		header('Content-disposition: attachment; filename="' . $name . '"');
```

### ⚪ PATH_TRAVERSAL — `lib/packages/data/out.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/packages/data/out.php
+++ b/lib/packages/data/out.php
@@ -53 +53 @@
+	// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 	unlink($path . $tempfilename);
```

### ⚪ FILE_DELETE — `lib/packages/data/out.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/packages/data/out.php
+++ b/lib/packages/data/out.php
@@ -53 +53 @@
+	// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 	unlink($path . $tempfilename);
```

### 🔶 FILE_UPLOAD — `lib/packages/Mpdf/Mpdf.php:9501` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in Output (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/packages/Mpdf/Mpdf.php:27255` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in OverWrite (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dk-pdf
Version:         2.3.1
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $fd = fopen($path . $tempfilename, 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
