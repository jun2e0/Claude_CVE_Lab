# Vulnerability Scan Report — `business-reviews-wp` v1.0.17

- Generated: 2026-08-03 07:47:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5bb7213a9453c815dd836cee4614accbc7ecd46a63c9a834a59c817e05acc9dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `app/Controllers/Ajax/Facebook.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Ajax/Facebook.php
+++ b/app/Controllers/Ajax/Facebook.php
@@ -21 +21 @@
+// FIX: wp_http_validate_url( $page_secrect_info ) + host allowlist before the request
 $page_secrect_info = wp_remote_get( 'https://graph.facebook.com/' . $user_id . '/accounts?fields=name,access_token&access_token=' . $access_token );
```

---

```
======================================
Round Summary

Target:          business-reviews-wp
Version:         1.0.17
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
