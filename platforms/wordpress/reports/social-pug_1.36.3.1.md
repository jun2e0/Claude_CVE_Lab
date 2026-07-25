# Vulnerability Scan Report — `social-pug` v1.36.3.1

- Generated: 2026-07-25 16:46:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9da7845a9d27e6be5570092050fb6ed8f637072835e5aaf7e79057e013d4892`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/admin/views/view-submenu-page-dashboard.php:178` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/view-submenu-page-dashboard.php
+++ b/inc/admin/views/view-submenu-page-dashboard.php
@@ -178 +178 @@
+// FIX: esc_html( $post['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr data-post-id="<?=$post['id'];?>">
```

### 🔵 XSS — `inc/admin/submenu-page-dashboard.php:403` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/submenu-page-dashboard.php
+++ b/inc/admin/submenu-page-dashboard.php
@@ -403 +403 @@
+	// FIX: esc_html( $arguments['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<h3>Quick Edit: <a title="View this post" href="' . get_the_permalink( $arguments['post_id'] ) . '" target="_blank">' . get_the_title( $arguments['post_id'] ) . '</a> <a title="Edit this post" href="' . admin_url( 'post.php?post=' . $arguments['post_id'] . '&action=edit' ) . '" target="_blank"><span class="dashicons dashicons-edit"></span></a></h3>';
```

### 🔵 XSS — `inc/admin/submenu-page-dashboard.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/submenu-page-dashboard.php
+++ b/inc/admin/submenu-page-dashboard.php
@@ -409 +409 @@
+	// FIX: esc_html( $arguments['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" id="dpsp-dashboard-edit-post-id" name="dpsp-dashboard-edit-post-id" value="' . $arguments['post_id'] . '" />'."\n";
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-social-pug.php:296` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dpsp_ajax_lite_save_and_activate_license`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler dpsp_ajax_lite_save_and_activate_license() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['dpsp_nonce_lite_save_and_activate_license'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-social-pug.php:295` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dpsp_ajax_lite_save_and_activate_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dpsp_ajax_lite_save_and_activate_license() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-metaboxes.php:697` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dpsp_refresh_share_counts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dpsp_refresh_share_counts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/views/view-submenu-page-dashboard.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/view-submenu-page-dashboard.php
+++ b/inc/admin/views/view-submenu-page-dashboard.php
@@ -185 +185 @@
+// FIX: esc_html( $post['saves_count'] )   /* or esc_attr / wp_kses_post depending on context */
 echo number_format( $post['saves_count'], 0, '', ',' );
```

### ⚫ OPEN_REDIRECT — `inc/class-admin-notices.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin-notices.php
+++ b/inc/class-admin-notices.php
@@ -474 +474 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 				wp_redirect($_SERVER['HTTP_REFERER']);
```

---

```
======================================
Round Summary

Target:          social-pug
Version:         1.36.3.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      <tr data-post-id="<?=$post['id'];?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
