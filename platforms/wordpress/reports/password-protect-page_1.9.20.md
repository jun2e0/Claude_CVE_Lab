# Vulnerability Scan Report — `password-protect-page` v1.9.20

- Generated: 2026-07-27 06:57:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `714ebe80b73419ee2ddfabd40695afd91e9b085be3a3f99d77174ca16c07f582`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/services/class-ppw-content-protection.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ppw_pcp_validate_password`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler validate_password() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          password-protect-page
Version:         1.9.20
Finding:         broken_access_control via unauth-ajax:ppw_pcp_validate_password
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      ppw_pcp_validate_password -> validate_password()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
