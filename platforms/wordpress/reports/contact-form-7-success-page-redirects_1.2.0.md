# Vulnerability Scan Report — `contact-form-7-success-page-redirects` v1.2.0

- Generated: 2026-08-12 01:38:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a0c1476ff4ae7d862af7966f0c7d4c5bf767660dee7c46ca342175aa0854a249`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `cf7-success-page-redirects.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/cf7-success-page-redirects.php
+++ b/cf7-success-page-redirects.php
@@ -151 +151 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $success_page, home_url() ) )
 wp_redirect( get_permalink( $success_page ) );
```

---

```
======================================
Round Summary

Target:          contact-form-7-success-page-redirects
Version:         1.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
