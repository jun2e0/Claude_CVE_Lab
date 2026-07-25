# Vulnerability Scan Report — `ikhokha-payment-gateway` v3.0.3

- Generated: 2026-07-25 05:58:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `759d272245d58044e5f29ebdc72ef5a89f62f79a70a2302acf59f4815decd60d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `index.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -457 +457 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = json_decode(file_get_contents("php://input"), true);
```

---

```
======================================
Round Summary

Target:          ikhokha-payment-gateway
Version:         3.0.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
