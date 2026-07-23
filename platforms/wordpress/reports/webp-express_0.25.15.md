# Vulnerability Scan Report — `webp-express` v0.25.15

- Generated: 2026-07-23 02:25:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04f761cf421f2895bf2ec00a743deb30412229a1e9b7f0b546defbd9662a0ef5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `lib/classes/ConvertHelperIndependent.php:587` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $source)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/classes/ConvertHelperIndependent.php
+++ b/lib/classes/ConvertHelperIndependent.php
@@ -587 +587 @@
+// FIX: sanitize_file_name( basename( $logFile ) ) + base-dir containment check
 file_put_contents($logFile, $text);
```

### 🟢 LFI — `lib/classes/WCFMApi.php:264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $info/$path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/lib/classes/WCFMApi.php
+++ b/lib/classes/WCFMApi.php
@@ -264 +264 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen($path, 'r');
```

### 🟢 LFI — `lib/classes/WCFMApi.php:355` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/classes/WCFMApi.php
+++ b/lib/classes/WCFMApi.php
@@ -355 +355 @@
+// FIX: use an allowlist; validate_file($logContent) and restrict to a known base dir
 $logContent = file_get_contents($logFile);
```

### 🟢 PATH_TRAVERSAL — `lib/classes/WCFMApi.php:647` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/classes/WCFMApi.php
+++ b/lib/classes/WCFMApi.php
@@ -647 +647 @@
+// FIX: sanitize_file_name( basename( $destinationPath ) ) + base-dir containment check
 if (@!unlink($destinationPath)) {
```

---

```
======================================
Round Summary

Target:          webp-express
Version:         0.25.15
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      file_put_contents($logFile, $text);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
