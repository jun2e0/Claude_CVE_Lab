# Vulnerability Scan Report — `wp-consent-api` v2.0.1

- Generated: 2026-07-29 07:02:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e4b1e0cc4a3bf1f078343e8ba66a19edc382f88c9e59238ff764055ca53a6c5d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `inc/api-functions.php:323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/api-functions.php
+++ b/inc/api-functions.php
@@ -323 +323 @@
+// FIX: strip CR/LF and sanitize before header( $cookie_name )
 setcookie( $cookie_name, wp_json_encode( $consented_services ), time() + $expiration, '/' );
```

---

```
======================================
Round Summary

Target:          wp-consent-api
Version:         2.0.1
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      setcookie( $cookie_name, wp_json_encode( $consented_services ), time() + $expira
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
