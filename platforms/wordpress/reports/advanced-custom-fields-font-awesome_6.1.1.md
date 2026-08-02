# Vulnerability Scan Report — `advanced-custom-fields-font-awesome` v6.1.1

- Generated: 2026-08-02 12:31:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed3c217c25b7f65d83606424c69731ff29d6cee22f66df3b387e73058389a2fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `assets/inc/class-ACFFA-Loader-7.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/inc/class-ACFFA-Loader-7.php
+++ b/assets/inc/class-ACFFA-Loader-7.php
@@ -57 +57 @@
+// FIX: wp_http_validate_url( $remote_get ) + host allowlist before the request
 $remote_get = wp_remote_post('https://api.fontawesome.com', [
```

---

```
======================================
Round Summary

Target:          advanced-custom-fields-font-awesome
Version:         6.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
