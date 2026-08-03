# Vulnerability Scan Report — `poll-wp` v2.6.0

- Generated: 2026-08-03 07:37:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `612f7f5282ca0bfd11bd9578b9a4b1d50f9d44da11245f8709cc72643e88385c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/class-ts_poll_list.php:197` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-ts_poll_list.php
+++ b/admin/class-ts_poll_list.php
@@ -197 +197 @@
+						// FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
 						echo self::ts_poll_admin_notice( 'notice notice-success', esc_html__( "{$count} poll was successfully deleted.", 'tspoll' ) );
```

### 🔵 XSS — `admin/class-ts_poll_list.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-ts_poll_list.php
+++ b/admin/class-ts_poll_list.php
@@ -202 +202 @@
+						// FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
 						echo self::ts_poll_admin_notice( 'notice notice-success', esc_html__( "{$count} poll was successfully copied.", 'tspoll' ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ts_poll.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tsp_vue_function`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tsp_vue_function() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tsp_vote_nonce_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          poll-wp
Version:         2.6.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo self::ts_poll_admin_notice( 'notice notice-success', esc_html__( "{$count} 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
