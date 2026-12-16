# Vulnerability Scan Report — `json-api-user` v4.1.4

- Generated: 2026-12-16 22:34:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `057fc96e140808deb5320c0ea6fd1f6c7b01ba91bf8d4bee1788783c13b798bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `json-api-user.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in json_api_user_checkAuthCookie - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          json-api-user
Version:         4.1.4
Finding:         auth_bypass via login after lookup, nothing verified
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_set_current_user($user->ID, $user->user_login);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
