# Vulnerability Scan Report — `login-as-user` v1.7.2

- Generated: 2026-08-18 08:01:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ced04869c15200707d161770e9e455d715efec78bf8c7761677d7db794805974`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `includes/class-w357-login-as-user.php:1106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in login_as_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-w357-login-as-user.php:1107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in login_as_user - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          login-as-user
Version:         1.7.2
Finding:         auth_bypass via login after lookup, nothing verified
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_set_auth_cookie($user_id, $remember, '', $new_token);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
