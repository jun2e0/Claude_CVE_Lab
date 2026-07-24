# Vulnerability Scan Report — `advanced-post-block` v2.2.2

- Generated: 2026-07-24 06:43:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `80b8a07999bc272df572aec2c74a0620df6ffd3d42854593cbdbdfa25bb7f330`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Tracker.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:apb_post_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler incrementView() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['apb_post_view_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Tracker.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:apb_post_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax incrementView() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Templates/Templates.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:apb_template_favorites`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax apb_template_favorites() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-post-block
Version:         2.2.2
Finding:         broken_access_control via unauth-ajax:apb_post_view
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      apb_post_view -> incrementView()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
