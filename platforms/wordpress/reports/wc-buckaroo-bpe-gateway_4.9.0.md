# Vulnerability Scan Report — `wc-buckaroo-bpe-gateway` v4.9.0

- Generated: 2026-07-29 06:12:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38f9696d84c57f2b3a8a9fede1b1d437bf59ca882264dd380e32afacdec9f5b9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `src/Services/LoggerStorage.php:82` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $name)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Services/LoggerStorage.php
+++ b/src/Services/LoggerStorage.php
@@ -82 +82 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 header("Content-Disposition:attachment; filename={$name}");
```

### 🟢 LFI — `src/Services/LoggerStorage.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $name)]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/src/Services/LoggerStorage.php
+++ b/src/Services/LoggerStorage.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 readfile($file);
```

## Cross-verified false positives

### ⚫ LFI — `src/ResponseParser/ResponseRegistry.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/ResponseParser/ResponseRegistry.php
+++ b/src/ResponseParser/ResponseRegistry.php
@@ -33 +33 @@
+            // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
             $data = json_decode(file_get_contents('php://input'), true) ?: [];
```

### ⚫ LFI — `src/Services/Request.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Services/Request.php
+++ b/src/Services/Request.php
@@ -99 +99 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wc-buckaroo-bpe-gateway
Version:         4.9.0
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      header("Content-Disposition:attachment; filename={$name}");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
