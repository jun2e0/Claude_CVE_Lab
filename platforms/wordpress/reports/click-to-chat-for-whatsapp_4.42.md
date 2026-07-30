# Vulnerability Scan Report — `click-to-chat-for-whatsapp` v4.42

- Generated: 2026-07-30 04:38:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `118d0f85fe70ab3dc35132001b06b421284aa93a1d62eb6975401dd233b1020b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `new/admin/feedback/class-ht-ctc-admin-deactivate-feedback.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/new/admin/feedback/class-ht-ctc-admin-deactivate-feedback.php
+++ b/new/admin/feedback/class-ht-ctc-admin-deactivate-feedback.php
@@ -212 +212 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 wp_remote_post( $url, $request_args );
```

---

```
======================================
Round Summary

Target:          click-to-chat-for-whatsapp
Version:         4.42
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
