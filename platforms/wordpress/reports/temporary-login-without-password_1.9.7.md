# Vulnerability Scan Report — `temporary-login-without-password` v1.9.7

- Generated: 2026-07-29 10:16:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `88d94f45d810706de698b7f847331b33440a7618b9afb31fe208012559f69aae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/feedback/class-ig-feedback.php:1906` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/feedback/class-ig-feedback.php
+++ b/includes/feedback/class-ig-feedback.php
@@ -1906 +1906 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
```

---

```
======================================
Round Summary

Target:          temporary-login-without-password
Version:         1.9.7
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
