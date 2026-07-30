# Vulnerability Scan Report — `ameliabooking` v2.4.5

- Generated: 2026-07-30 08:29:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e57d3a009a84b3a7374baf86d64c1401ea648ef4e35917ccfaf7975db8619232`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `src/Application/Controller/Google/VerifyRecaptchaController.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Application/Controller/Google/VerifyRecaptchaController.php
+++ b/src/Application/Controller/Google/VerifyRecaptchaController.php
@@ -35 +35 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          ameliabooking
Version:         2.4.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
