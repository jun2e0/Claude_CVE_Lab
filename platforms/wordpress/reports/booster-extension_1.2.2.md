# Vulnerability Scan Report — `booster-extension` v1.2.2

- Generated: 2026-08-20 07:32:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d688dadf45627e5a20d81bf397dc9811c9282f72231f0dd57ef81d2ce197504`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 6 |
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/twp-be-like-dislike.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:booster_extension_like_dislike`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler booster_extension_like_dislike_callback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['be_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/twp-be-like-dislike.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:booster_extension_like_dislike`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax booster_extension_like_dislike_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/twp-be-post-reactions.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:booster_extension_post_react`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler booster_extension_post_react_callback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['be_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/twp-be-post-reactions.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:booster_extension_post_react`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax booster_extension_post_react_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/frontend/read-later.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:booster_extension_read_later_post_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler booster_extension_read_later_post_ajax_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['be_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/frontend/read-later.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:booster_extension_read_later_post_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax booster_extension_read_later_post_ajax_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          booster-extension
Version:         1.2.2
Finding:         broken_access_control via unauth-ajax:booster_extension_like_dislike
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      booster_extension_like_dislike -> booster_extension_like_dislike_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
