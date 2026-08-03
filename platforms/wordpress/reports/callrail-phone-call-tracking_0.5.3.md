# Vulnerability Scan Report — `callrail-phone-call-tracking` v0.5.3

- Generated: 2026-08-03 03:26:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bda0403d73739c447dfac21dd1c85c3ce11c3ac0b20bd122c2d93f7c1c8b223f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `callrail.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/callrail.php
+++ b/callrail.php
@@ -52 +52 @@
+			// FIX: strip CR/LF and sanitize before header( $key )
 			setcookie( $key, $params[ $key ], $duration, '/', $domain );
```

---

```
======================================
Round Summary

Target:          callrail-phone-call-tracking
Version:         0.5.3
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      setcookie( $key, $params[ $key ], $duration, '/', $domain );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
