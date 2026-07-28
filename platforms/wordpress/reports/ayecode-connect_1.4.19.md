# Vulnerability Scan Report — `ayecode-connect` v1.4.19

- Generated: 2026-07-28 11:07:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ba9cff258cb1451ad969896a4caa61a4d4f1bda19e959bdb211d0ca221c62ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `includes/class-ayecode-connect-turnstile.php:913` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ayecode-connect-turnstile.php
+++ b/includes/class-ayecode-connect-turnstile.php
@@ -913 +913 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
```

---

```
======================================
Round Summary

Target:          ayecode-connect
Version:         1.4.19
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
