# Vulnerability Scan Report — `secure-passkeys` v1.3.0

- Generated: 2026-07-29 04:35:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a3c8df4e252404fa476b9b98e014953c13af6abeb2e100d66e292a4bb01774ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/ajax/secure-passkeys-frontend-ajax.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:secure_passkeys_frontend_get_login_options`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_login_options() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ajax/secure-passkeys-frontend-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:secure_passkeys_frontend_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler login() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ajax/secure-passkeys-frontend-ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:secure_passkeys_frontend_register_passkey`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax register_passkey() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          secure-passkeys
Version:         1.3.0
Finding:         broken_access_control via unauth-ajax:secure_passkeys_frontend_get_login_options
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      secure_passkeys_frontend_get_login_options -> get_login_options()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
