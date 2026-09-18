# Vulnerability Scan Report — `wp-lucky-wheel` v1.1.3

- Generated: 2026-09-18 07:50:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e4db10dbe02df2282b20ec87f3018ca14685315f7b114cf349cf50678377cda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/frontend.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wplwl_get_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler get_email() reads/renders post content or meta, writes option/meta/user/post, dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/frontend.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wplwl_get_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax get_email() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `frontend/frontend.php:614` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_email is [PUBLIC | HIGH] with guard=wordpress_lucky_wheel_nonce_action and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-lucky-wheel
Version:         1.1.3
Finding:         broken_access_control via unauth-ajax:wplwl_get_email
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wplwl_get_email -> get_email()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
