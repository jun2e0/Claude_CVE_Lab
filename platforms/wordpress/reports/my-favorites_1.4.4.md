# Vulnerability Scan Report — `my-favorites` v1.4.4

- Generated: 2026-08-10 10:41:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `de482f7cf6aad99546856ff94ade099053c5569de15b68d4eeb7d54e71a8eaa3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `function.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ccc_my_favorite-list-action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler list_posts_action() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `function.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ccc_my_favorite-update-action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax usermeta_my_favorite_update() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          my-favorites
Version:         1.4.4
Finding:         broken_access_control via unauth-ajax:ccc_my_favorite-list-action
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      ccc_my_favorite-list-action -> list_posts_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
