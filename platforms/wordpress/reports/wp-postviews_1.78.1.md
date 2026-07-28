# Vulnerability Scan Report — `wp-postviews` v1.78.1

- Generated: 2026-07-28 12:50:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `22dde9fe3af37e90d128fb7840aec416fe75c85362d818a5758018e692b1e0ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-postviews.php:799` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:postviews`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler increment_views() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_postviews_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-postviews.php:798` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:postviews`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax increment_views() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-postviews
Version:         1.78.1
Finding:         broken_access_control via unauth-ajax:postviews
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      postviews -> increment_views()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
