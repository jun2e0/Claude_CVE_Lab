# Vulnerability Scan Report — `wp-mapit` v3.1.1

- Generated: 2026-07-29 07:24:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1929c369de151a3ad641108e4050f935e6a267d52125319d8d893d8575afeb3e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `wp_mapit/classes/class-wp-mapit-admin-ajax.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp_mapit/classes/class-wp-mapit-admin-ajax.php
+++ b/wp_mapit/classes/class-wp-mapit-admin-ajax.php
@@ -70 +70 @@
+// FIX: wp_http_validate_url( $content ) + host allowlist before the request
 $content = wp_remote_retrieve_body( wp_remote_get( $request_url ) );
```

---

```
======================================
Round Summary

Target:          wp-mapit
Version:         3.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
