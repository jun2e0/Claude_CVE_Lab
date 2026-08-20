# Vulnerability Scan Report — `wp-optin-wheel` v1.5.2

- Generated: 2026-08-20 11:55:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `215fefa008327daa389d89cf2e2d7a53fd452b70c095e59d058561b901e1dea5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `code/services/class-mailchimp-service.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $type)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/code/services/class-mailchimp-service.php
+++ b/code/services/class-mailchimp-service.php
@@ -95 +95 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = $method === 'post' ? wp_remote_post( $url, $options) : wp_remote_get($url,$options);
```

---

```
======================================
Round Summary

Target:          wp-optin-wheel
Version:         1.5.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
