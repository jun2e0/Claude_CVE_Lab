# Vulnerability Scan Report — `widgets-for-google-reviews-and-ratings` v1.0.22

- Generated: 2026-08-03 10:20:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9e4991046534419bfd5c61b5dce87605f32f5b4b1a7bd114fa5b8c1623c38c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `admin/class-widgets-for-google-reviews-and-ratings-admin.php:821` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-widgets-for-google-reviews-and-ratings-admin.php
+++ b/admin/class-widgets-for-google-reviews-and-ratings-admin.php
@@ -821 +821 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args);
```

---

```
======================================
Round Summary

Target:          widgets-for-google-reviews-and-ratings
Version:         1.0.22
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
