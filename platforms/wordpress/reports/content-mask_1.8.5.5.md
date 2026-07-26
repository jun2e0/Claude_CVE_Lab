# Vulnerability Scan Report — `content-mask` v1.8.5.5

- Generated: 2026-07-26 13:33:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3ca62c38c72ba871d59e0624c5e15cffc959f8f36f647da52b0c5579b55462fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `content-mask.php:330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/content-mask.php
+++ b/content-mask.php
@@ -330 +330 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 		return is_callable( $sanitizer ) ? call_user_func( $sanitizer, $value ) : $value;
```

---

```
======================================
Round Summary

Target:          content-mask
Version:         1.8.5.5
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return is_callable( $sanitizer ) ? call_user_func( $sanitizer, $value ) : $value
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
