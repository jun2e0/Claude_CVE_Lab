# Vulnerability Scan Report — `vigilante` v2.9.3

- Generated: 2026-08-03 10:11:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b83502808e21cde500524597f46467d4fbe6f21cf20dbcbba093a1862b029d21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-two-factor-email.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:vigilante_resend_2fa_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_resend_code() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          vigilante
Version:         2.9.3
Finding:         broken_access_control via unauth-ajax:vigilante_resend_2fa_code
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      vigilante_resend_2fa_code -> ajax_resend_code()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
