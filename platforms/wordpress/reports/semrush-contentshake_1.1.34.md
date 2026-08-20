# Vulnerability Scan Report — `semrush-contentshake` v1.1.34

- Generated: 2026-08-20 05:39:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48dfa02bcc36938da3af03b79280282809b31ab9836e14f0fd4c05fa5e8da5e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `contentshake.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in check_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `contentshake.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in check_accepted_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          semrush-contentshake
Version:         1.1.34
Finding:         auth_bypass via login as request-chosen user
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_set_current_user( $this->get_user_by_token( $token ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
