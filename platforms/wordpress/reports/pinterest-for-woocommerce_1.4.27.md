# Vulnerability Scan Report — `pinterest-for-woocommerce` v1.4.27

- Generated: 2026-07-29 03:10:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a91b29aead78895c771bb312ecb240d63b87e75b2c1f6fafbb3296c0c398bb4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `src/API/Base.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $request)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/API/Base.php
+++ b/src/API/Base.php
@@ -292 +292 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $request['url'], $request_args );
```

---

```
======================================
Round Summary

Target:          pinterest-for-woocommerce
Version:         1.4.27
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_request( $request['url'], $request_args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
