# Vulnerability Scan Report — `featured-image-from-url` v5.3.3

- Generated: 2026-07-29 10:14:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24a8e188aba7afacd04de08c6e4f1638b3cb7b4da2f3f31c06a2137aa3c6cd83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `admin/debug.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/debug.php
+++ b/admin/debug.php
@@ -52 +52 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = @file_get_contents($path);
```

### 🟢 HEADER_INJECTION — `admin/debug.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/debug.php
+++ b/admin/debug.php
@@ -65 +65 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Content-Type', 'text/plain; charset=' . get_option('blog_charset'));
```

---

```
======================================
Round Summary

Target:          featured-image-from-url
Version:         5.3.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $content = @file_get_contents($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
