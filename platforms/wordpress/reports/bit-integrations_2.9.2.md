# Vulnerability Scan Report — `bit-integrations` v2.9.2

- Generated: 2026-07-24 07:25:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9bedb360f8eabf58cb86eda7a248afe92ce19f34315ab98b22a361935a715438`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `backend/Core/Util/Route.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/Core/Util/Route.php
+++ b/backend/Core/Util/Route.php
@@ -125 +125 @@
+                        // FIX: use an allowlist; validate_file($inputJSON) and restrict to a known base dir
                         $inputJSON = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          bit-integrations
Version:         2.9.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
