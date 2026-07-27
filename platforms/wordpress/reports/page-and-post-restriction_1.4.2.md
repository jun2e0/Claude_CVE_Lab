# Vulnerability Scan Report — `page-and-post-restriction` v1.4.2

- Generated: 2026-07-27 13:20:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `61b9b5d943add110fbb91a5c8e5b376bcc70ac03407e5931308186768708a203`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `page-restriction-utility.php:665` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/page-restriction-utility.php
+++ b/page-restriction-utility.php
@@ -665 +665 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callable ) + allowlist
 				return call_user_func($callable, $post_value);
```

---

```
======================================
Round Summary

Target:          page-and-post-restriction
Version:         1.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return call_user_func($callable, $post_value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
