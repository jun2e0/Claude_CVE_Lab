# Vulnerability Scan Report — `core-web-vitals-pagespeed-booster` v1.0.30

- Generated: 2026-07-28 05:17:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f06f34d0298c96623c974218883127cdc4f4b954c960c9e225c8218ac34f785`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `includes/admin/class-cwvpb-newsletter.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-cwvpb-newsletter.php
+++ b/includes/admin/class-cwvpb-newsletter.php
@@ -53 +53 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, array('timeout' => 15, 'sslverify' => false, 'body' => $api_params));
```

---

```
======================================
Round Summary

Target:          core-web-vitals-pagespeed-booster
Version:         1.0.30
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
