# Vulnerability Scan Report — `writesonic` v1.0.6

- Generated: 2026-08-10 10:27:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `978077b2e7c33054710deeae0b811e83c2c9d9180e76f460b8ec9da34f71b17b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `writesonic.php:620` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in checkAPIKeyAuth - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          writesonic
Version:         1.0.6
Finding:         auth_bypass via login as request-chosen user
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_set_current_user(self::get_user_by_token($auth, $user));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
