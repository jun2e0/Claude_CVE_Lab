# Vulnerability Scan Report — `authyo-otp-for-contact-form-7` v1.0.33

- Generated: 2026-09-12 09:14:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `820bdc453fd0bb3033397bdf41a021583b9a19dfc43139d1f2357642a11d3f4e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ SSRF — `includes/class-authyo-deactivation.php:390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-authyo-deactivation.php
+++ b/includes/class-authyo-deactivation.php
@@ -390 +390 @@
+// FIX: wp_http_validate_url( $args ) + host allowlist before the request
 wp_remote_request(self::FEEDBACK_API_URL, $args);
```

### ⚫ SSRF — `includes/support/class-authyo-support.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/support/class-authyo-support.php
+++ b/includes/support/class-authyo-support.php
@@ -169 +169 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::WEBHOOK_URL, [
```

---

```
======================================
Round Summary

Target:          authyo-otp-for-contact-form-7
Version:         1.0.33
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
