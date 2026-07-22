# Vulnerability Scan Report — `texty` v2.0.1

- Generated: 2026-07-22 07:10:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08810bec381a817762d0376fe0f24345d2a6bd43946e2a4a2ef20b1f28c42cdc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `includes/Gateways/Plivo.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Gateways/Plivo.php
+++ b/includes/Gateways/Plivo.php
@@ -144 +144 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_get( $endpoint, $args );
```

---

```
======================================
Round Summary

Target:          texty
Version:         2.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
