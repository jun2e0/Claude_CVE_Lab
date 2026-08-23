# Vulnerability Scan Report — `login-with-yourmembership` v1.1.9

- Generated: 2026-08-23 07:57:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a226425823ad9a6cf9a2482734ec723b0812235e2e931c190f00e8fda54855e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `class-moym-sso.php:370` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in moym_create_auth_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          login-with-yourmembership
Version:         1.1.9
Finding:         auth_bypass via login after lookup, nothing verified
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_set_auth_cookie( $user->ID, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
