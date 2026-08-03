# Vulnerability Scan Report — `404-solution` v4.3.2

- Generated: 2026-08-03 00:08:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db1082f4df04a8d81267f096913ea3733ae54388dd662af168b458349a032248`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/import/ExportService.php:128` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/import/ExportService.php
+++ b/includes/import/ExportService.php
@@ -128 +128 @@
+// FIX: use an allowlist; validate_file($tempFile) and restrict to a known base dir
 readfile($tempFile);
```

### 🟢 LFI — `includes/import/ImportService.php:102` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/import/ImportService.php
+++ b/includes/import/ImportService.php
@@ -102 +102 @@
+// FIX: use an allowlist; validate_file($file_handle) and restrict to a known base dir
 $file_handle = fopen($tmpName, 'r');
```

### 🟢 HEADER_INJECTION — `includes/services/PreviousRequestCookieTracker.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/services/PreviousRequestCookieTracker.php
+++ b/includes/services/PreviousRequestCookieTracker.php
@@ -46 +46 @@
+// FIX: strip CR/LF and sanitize before header( $cookieName )
 setcookie($cookieName, $requestedUrl, abj_clock()->now() + (60 * 4), "/");
```

### 🟢 HEADER_INJECTION — `includes/services/PreviousRequestCookieTracker.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/services/PreviousRequestCookieTracker.php
+++ b/includes/services/PreviousRequestCookieTracker.php
@@ -54 +54 @@
+// FIX: strip CR/LF and sanitize before header( $cookieName )
 setcookie($cookieName . '_UPDATE_URL', $updateUrl, abj_clock()->now() + (60 * 4), "/");
```

---

```
======================================
Round Summary

Target:          404-solution
Version:         4.3.2
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      readfile($tempFile);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
