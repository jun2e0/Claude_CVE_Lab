# Vulnerability Scan Report — `the-plus-addons-for-elementor-page-builder` v6.4.17

- Generated: 2026-07-28 14:32:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be5df335ed89da6d33f572db2b6088642645d0d0a90c7a4e6977d987a3685543`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/dashboard/class-tpae-dashboard-ajax.php:783` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard/class-tpae-dashboard-ajax.php
+++ b/includes/admin/dashboard/class-tpae-dashboard-ajax.php
@@ -783 +783 @@
+// FIX: wp_http_validate_url( $theme ) + host allowlist before the request
 $theme = wp_remote_get( $theme_zip_url );
```

### 🟡 SSRF — `includes/admin/dashboard/class-tpae-dashboard-ajax.php:845` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard/class-tpae-dashboard-ajax.php
+++ b/includes/admin/dashboard/class-tpae-dashboard-ajax.php
@@ -845 +845 @@
+// FIX: wp_http_validate_url( $api_url ) + host allowlist before the request
 ? wp_remote_post( $api_url, $args )
```

### 🟡 SSRF — `includes/user-experience/class-tp-deactivate-feedback.php:314` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user-experience/class-tp-deactivate-feedback.php
+++ b/includes/user-experience/class-tp-deactivate-feedback.php
@@ -314 +314 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/enqueue/plus-generator.php:1206` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:plus_purge_current_clear`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax theplus_current_page_clear_cache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/enqueue/plus-generator.php:1218` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smart_perf_clear_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax theplus_smart_perf_clear_cache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/widgets-feature/class-tp-load-more.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:L_theplus_more_post`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler L_theplus_more_post_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['theplus-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          the-plus-addons-for-elementor-page-builder
Version:         6.4.17
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $theme = wp_remote_get( $theme_zip_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
