# Vulnerability Scan Report — `facebook-by-weblizar` v3.2.1

- Generated: 2026-07-22 08:49:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed4ac926e12e4ae156a3e49453ed4e6b37621f614950dc606e3af5f7a485cf40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `function/facebook-feed-shortcode-data.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/function/facebook-feed-shortcode-data.php
+++ b/function/facebook-feed-shortcode-data.php
@@ -100 +100 @@
+// FIX: wp_http_validate_url( $jsondata ) + host allowlist before the request
 if (!$jsondata = wp_remote_get($data_string) || (!wp_remote_retrieve_body($jsondata))) {
```

---

```
======================================
Round Summary

Target:          facebook-by-weblizar
Version:         3.2.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
