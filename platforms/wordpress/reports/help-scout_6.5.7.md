# Vulnerability Scan Report — `help-scout` v6.5.7

- Generated: 2026-08-27 13:45:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ac6b99bd67602b03b6808a497188f9183afab83134ce370d3b8bcb04e7e5f3c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 SSRF — `controllers/Forms.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/Forms.php
+++ b/controllers/Forms.php
@@ -159 +159 @@
+						// FIX: wp_http_validate_url( $_FILES['message_attachment'] ) + host allowlist before the request
 						'data' => base64_encode( wp_remote_get( sanitize_text_field( $_FILES['message_attachment']['tmp_name'][ $n ] ) ) ),
```

---

```
======================================
Round Summary

Target:          help-scout
Version:         6.5.7
Finding:         ssrf via wp_remote
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      'data' => base64_encode( wp_remote_get( sanitize_text_field( $_FILES['message_at
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
