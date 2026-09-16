# Vulnerability Scan Report — `wooshark-aliexpress-importer` v3.0.1

- Generated: 2026-09-16 01:48:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a85d713466368f095c83229f5e133ebbd5f00835aa9dc5d6b99b3a1df76545bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-admin.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sharkdropship_update_views`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sharkdropship_ajax_update_views() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sharkdropship_frontend_track_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sharkdropship_frontend_track_view() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sharkdropship_frontend_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sharkdropship_frontend_track_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sharkdropship_frontend_track_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wooshark-aliexpress-importer
Version:         3.0.1
Finding:         broken_access_control via authed-ajax:sharkdropship_update_views
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sharkdropship_update_views -> sharkdropship_ajax_update_views()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
