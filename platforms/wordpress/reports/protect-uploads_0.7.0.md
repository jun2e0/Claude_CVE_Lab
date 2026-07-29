# Vulnerability Scan Report — `protect-uploads` v0.7.0

- Generated: 2026-07-29 05:46:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4847e0ce6071432087d225324ab6613be73788566e1cba4f98bf3e44263a7783`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-protect-uploads-passwords.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:verify_attachment_password`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler verify_attachment_password() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['protect_uploads_verify_password'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          protect-uploads
Version:         0.7.0
Finding:         broken_access_control via unauth-ajax:verify_attachment_password
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      verify_attachment_password -> verify_attachment_password()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
