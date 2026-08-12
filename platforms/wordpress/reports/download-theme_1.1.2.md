# Vulnerability Scan Report — `download-theme` v1.1.2

- Generated: 2026-08-12 08:16:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3177e911fdcfcc27dadc08e358f5e8dacd911857c97f548833b855f05e69198c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `download-theme.php:128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/download-theme.php
+++ b/download-theme.php
@@ -128 +128 @@
+// FIX: use an allowlist; validate_file($zip_file) and restrict to a known base dir
 readfile($zip_file);
```

### 🟢 HEADER_INJECTION — `download-theme.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/download-theme.php
+++ b/download-theme.php
@@ -122 +122 @@
+// FIX: strip CR/LF and sanitize before header( $zip_file )
 header('Content-Disposition: attachment; filename="'.basename($zip_file).'"');
```

### 🟢 HEADER_INJECTION — `download-theme.php:126` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/download-theme.php
+++ b/download-theme.php
@@ -126 +126 @@
+// FIX: strip CR/LF and sanitize before header( $zip_file )
 header('Content-Length: ' . filesize($zip_file));
```

### 🟢 PATH_TRAVERSAL — `download-theme.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/download-theme.php
+++ b/download-theme.php
@@ -129 +129 @@
+// FIX: sanitize_file_name( basename( $zip_file ) ) + base-dir containment check
 unlink($zip_file);
```

### 🟢 FILE_DELETE — `download-theme.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/download-theme.php
+++ b/download-theme.php
@@ -129 +129 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($zip_file);
```

---

```
======================================
Round Summary

Target:          download-theme
Version:         1.1.2
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      readfile($zip_file);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
