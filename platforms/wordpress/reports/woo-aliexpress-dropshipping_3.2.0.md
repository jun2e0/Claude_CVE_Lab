# Vulnerability Scan Report — `woo-aliexpress-dropshipping` v3.2.0

- Generated: 2026-09-20 03:20:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `302e86f4f88d7b9b02fa23cb98065036c8e97a4941cd17e9df77194a07e41d63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-multisupplier-admin.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:multisupplier_update_views`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax multisupplier_ajax_update_views() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-multisupplier-admin.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:multisupplier_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax multisupplier_ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-multisupplier-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:multisupplier_frontend_track_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler multisupplier_frontend_track_view() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-multisupplier-ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:multisupplier_frontend_track_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax multisupplier_frontend_track_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-multisupplier-admin.php:1091` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler multisupplier_ajax_dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=multisupplier_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-aliexpress-dropshipping
Version:         3.2.0
Finding:         broken_access_control via authed-ajax:multisupplier_update_views
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_multisupplier_update_views -> multisupplier_ajax_update_views()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
