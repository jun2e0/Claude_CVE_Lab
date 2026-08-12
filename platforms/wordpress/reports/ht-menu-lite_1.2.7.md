# Vulnerability Scan Report — `ht-menu-lite` v1.2.7

- Generated: 2026-08-12 08:18:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cc16d2a83ae69b5d373ab7d6782c3bbc111ef793dd8ba1db611b30c768cfc6e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `include/class.mega-menu.php:276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/class.mega-menu.php
+++ b/include/class.mega-menu.php
@@ -276 +276 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'ht_menu_options_' . $menu_id, $settings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/admin/include/template-library.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:htmegamenu_ajax_request`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler templates_ajax_request() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['htmenutemplates_import_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/admin/include/template-library.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htmegamenu_ajax_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax templates_ajax_request() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `include/admin/include/template-library.php:163` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler templates_ajax_request is [ANY-LOGGED-IN? | HIGH] with guard=htmenutemplates_import_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ht-menu-lite
Version:         1.2.7
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option( 'ht_menu_options_' . $menu_id, $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
