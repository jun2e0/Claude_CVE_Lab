# Vulnerability Scan Report — `logtivity` v3.3.7

- Generated: 2026-07-19 08:02:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ef2954245bedd06b168d91c460a516d2f04067567bb6ad0d86274e8b71489dd1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Logtivity_Admin.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:logtivity_update_settings`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['logtivity_update_settings'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Core/Admin/Logtivity_Admin.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:logtivity_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          logtivity
Version:         3.3.7
Finding:         broken_access_control via unauth-ajax:logtivity_update_settings
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      logtivity_update_settings -> update()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
