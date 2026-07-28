# Vulnerability Scan Report — `docket-cache` v26.04.04

- Generated: 2026-07-28 01:56:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57fa87dd3e5cedbf05281b2a101990e3c0a0da2a4a120bd4149826951b6c53a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `includes/compat.php:516` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/compat.php
+++ b/includes/compat.php
@@ -516 +516 @@
+            // FIX: sanitize_file_name( basename( $lock_file ) ) + base-dir containment check
             @file_put_contents($lock_file, $hostname, \LOCK_EX);
```

### 🟠 LFI — `includes/src/ReqAction.php:377` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/src/ReqAction.php
+++ b/includes/src/ReqAction.php
@@ -377 +377 @@
+                        // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                         $content = file_get_contents($file['tmp_name']);
```

---

```
======================================
Round Summary

Target:          docket-cache
Version:         26.04.04
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      @file_put_contents($lock_file, $hostname, \LOCK_EX);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
