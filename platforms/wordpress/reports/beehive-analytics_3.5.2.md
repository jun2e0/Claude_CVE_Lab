# Vulnerability Scan Report — `beehive-analytics` v3.5.2

- Generated: 2026-07-24 07:27:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dd5462d6384dca77f133db70204b57225d37f6bb326de506e1c8a5707e438fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `core/utils/abstracts/class-endpoint.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/utils/abstracts/class-endpoint.php
+++ b/core/utils/abstracts/class-endpoint.php
@@ -169 +169 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callback ) + allowlist
 			return call_user_func( $sanitize_callback, $value );
```

---

```
======================================
Round Summary

Target:          beehive-analytics
Version:         3.5.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return call_user_func( $sanitize_callback, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
