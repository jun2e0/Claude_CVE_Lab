# Vulnerability Scan Report — `passwordless-login` v1.1.4

- Generated: 2026-09-02 01:15:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `45b347ea2d1fc97e1c5228468e4f8341c53e77fd9925d5f2c0bce07703ac8484`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `passwordless_login.php:386` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in wpa_autologin_via_url - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          passwordless-login
Version:         1.1.4
Finding:         auth_bypass via login as request-chosen user
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_set_auth_cookie( $uid );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
