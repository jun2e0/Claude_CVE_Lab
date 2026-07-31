# Vulnerability Scan Report — `qi-addons-for-elementor` v1.11

- Generated: 2026-07-31 00:55:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `584e4547920fc80dd85f764bfea360333d8224d61168fa3291f9811484bb8efb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php:265` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php
+++ b/inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php
@@ -265 +265 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔵 OPTIONS_WRITE — `inc/admin/inc/admin-pages/sub-pages/settings/class-qiaddonsforelementor-admin-page-settings.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-pages/sub-pages/settings/class-qiaddonsforelementor-admin-page-settings.php
+++ b/inc/admin/inc/admin-pages/sub-pages/settings/class-qiaddonsforelementor-admin-page-settings.php
@@ -66 +66 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$results    = update_option( 'qi_addons_for_elementor_swiper_new', $new_swiper );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qi_addons_for_elementor_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qi-addons-for-elementor
Version:         1.11
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
