# Vulnerability Scan Report — `fb-messenger-live-chat` v1.5.0

- Generated: 2026-08-03 07:40:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `29bd60378f0e4ed6f055a11e3bd1808a81c77680ab1c9bdf90dfac106d28d979`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `fb-messenger-live-chat.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_zb_fbc_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_zb_fbc_code() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['update_zb_fbc_code'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `fb-messenger-live-chat.php:178` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_zb_fbc_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_zb_fbc_code() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fb-messenger-live-chat
Version:         1.5.0
Finding:         broken_access_control via unauth-ajax:update_zb_fbc_code
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_zb_fbc_code -> update_zb_fbc_code()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
