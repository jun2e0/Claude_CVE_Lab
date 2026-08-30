# Vulnerability Scan Report — `woo-custom-gateway` v1.6.6

- Generated: 2026-08-30 02:29:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b10105457ad755affbf1813a498f27e00f6fb15f1bbcc6bd80911a14bd9c3e61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `src/Helpers/Logger.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/Helpers/Logger.php
+++ b/src/Helpers/Logger.php
@@ -172 +172 @@
+            // FIX: strip CR/LF and sanitize before header( $cookie_name )
             setcookie($cookie_name, $unique_id, time() + MONTH_IN_SECONDS, "/", $domain, true, true);
```

---

```
======================================
Round Summary

Target:          woo-custom-gateway
Version:         1.6.6
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      setcookie($cookie_name, $unique_id, time() + MONTH_IN_SECONDS, "/", $domain, tru
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
