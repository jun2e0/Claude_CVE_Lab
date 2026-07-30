# Vulnerability Scan Report — `still-be-combine-social-photos` v0.21.0

- Generated: 2026-07-30 00:41:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6dd267da4a871ccf6d5b5cabdb6f1aec0b3ea81d92e94c0329bc13b21f44f8bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/class/class-rest-api.php:473` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class/class-rest-api.php
+++ b/includes/class/class-rest-api.php
@@ -473 +473 @@
+// FIX: wp_http_validate_url( $permalink ) + host allowlist before the request
 wp_remote_get( $permalink. 'media?size=l' );   // Image is acquired but not used
```

---

```
======================================
Round Summary

Target:          still-be-combine-social-photos
Version:         0.21.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_remote_get( $permalink. 'media?size=l' );   // Image is acquired but not used
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
