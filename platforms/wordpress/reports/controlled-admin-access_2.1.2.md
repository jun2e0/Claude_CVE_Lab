# Vulnerability Scan Report — `controlled-admin-access` v2.1.2

- Generated: 2026-07-31 14:13:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a660eaf9bc926db696880abdb763b19475413ec6f1328128456da9fd5d8ee3af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `core/app/backend/endpoints/class-abstract-endpoint.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/app/backend/endpoints/class-abstract-endpoint.php
+++ b/core/app/backend/endpoints/class-abstract-endpoint.php
@@ -18 +18 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          controlled-admin-access
Version:         2.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
