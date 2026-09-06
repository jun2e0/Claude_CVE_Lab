# Vulnerability Scan Report — `wpcomplete` v2.9.5.7

- Generated: 2026-09-06 04:09:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd3a915e18e2e42362b877208c9818f423a223851330b5e774bf70454c49f6d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 18 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-wpcomplete-admin.php:1227` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -1227 +1227 @@
+      // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
       echo "<div class=\"updated\"><p>{$message}</p></div>";
```

### 🟠 XSS — `admin/class-wpcomplete-admin.php:1230` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -1230 +1230 @@
+      // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
       echo "<div class=\"updated\"><p>{$message}</p></div>";
```

### 🟠 XSS — `admin/partials/wpcomplete-admin-courses.php:5` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpcomplete-admin-courses.php
+++ b/admin/partials/wpcomplete-admin-courses.php
@@ -5 +5 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo $_SERVER['REQUEST_URI']; ?>&amp;export" class="button button-primary">Export to CSV</a>
```

### 🟠 XSS — `admin/partials/wpcomplete-admin-post-completion.php:6` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpcomplete-admin-post-completion.php
+++ b/admin/partials/wpcomplete-admin-post-completion.php
@@ -6 +6 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo $_SERVER['REQUEST_URI']; ?>&amp;export" class="button button-primary">Export to CSV</a>
```

### 🟠 XSS — `admin/partials/wpcomplete-admin-user-completion.php:7` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpcomplete-admin-user-completion.php
+++ b/admin/partials/wpcomplete-admin-user-completion.php
@@ -7 +7 @@
+      // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo $_SERVER['REQUEST_URI']; ?>&amp;export" class="button button-primary">Export to CSV</a><br>
```

### 🟡 XSS — `includes/plugin-update-checker-3.1.php:813` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-update-checker-3.1.php
+++ b/includes/plugin-update-checker-3.1.php
@@ -813 +813 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🔵 OPTIONS_WRITE — `admin/class-wpcomplete-admin.php:773` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -773 +773 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( $this->plugin_name . '_license_key', $license);
```

### 🔵 HEADER_INJECTION — `admin/class-wpcomplete-admin.php:1860` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -1860 +1860 @@
+        // FIX: strip CR/LF and sanitize before header( $button_id )
         header("Content-Disposition: attachment; filename=\"wpcomplete-button-$button_id.csv\";");
```

### ⚪ LFI — `public/class-wpcomplete-public.php:1667` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -1667 +1667 @@
+        // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
         foreach ($args['include'] as $post_id) {
```

### 🔶 SQL_INJECTION — `admin/class-wpcomplete-admin.php:1367` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $user_activities reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wpcomplete-public.php:719` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_incomplete_background)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/wpcomplete-public-completed-button.php:3` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_completed_active_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/wpcomplete-public-incomplete-button.php:3` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_incomplete_active_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/wpcomplete-public-reset-link.php:4` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_reset_active_text)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `public/class-wpcomplete-public.php:1190` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_completable_list is [NO-GUARD | HIGH] with guard=wp_ajax_get_completable_list,wp_ajax_nopriv_get_completable_list and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `public/class-wpcomplete-public.php:788` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -788 +788 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
       wp_redirect( wp_login_url( $redirect ) );
```

### ⚫ OPEN_REDIRECT — `public/class-wpcomplete-public.php:1056` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -1056 +1056 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
       wp_redirect( wp_login_url( $redirect ) );
```

### ⚫ SSRF — `admin/class-wpcomplete-admin.php:783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -783 +783 @@
+// FIX: wp_http_validate_url( $check_response ) + host allowlist before the request
 $check_response = wp_remote_get( add_query_arg( $api_params, WPCOMPLETE_STORE_URL ), array( 'timeout' => 15, 'sslverify' => false ) );
```

### ⚫ SSRF — `admin/class-wpcomplete-admin.php:804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpcomplete-admin.php
+++ b/admin/class-wpcomplete-admin.php
@@ -804 +804 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( WPCOMPLETE_STORE_URL, array(
```

### ⚫ OPEN_REDIRECT — `public/class-wpcomplete-public.php:1035` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -1035 +1035 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['redirect'], home_url() ) )
         wp_redirect( $_REQUEST['redirect'] );
```

### ⚫ XSS — `admin/partials/wpcomplete-admin-display.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpcomplete-admin-display.php
+++ b/admin/partials/wpcomplete-admin-display.php
@@ -26 +26 @@
+				// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><?php echo wp_kses_post( urldecode( sanitize_text_field( wp_unslash( $_GET['message'] ) ) ) ); ?></p> <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
```

### ⚫ XSS — `public/class-wpcomplete-public.php:785` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -785 +785 @@
+      // FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
       echo json_encode( array( 'redirect' => wp_login_url( $redirect ) ) );
```

### ⚫ XSS — `public/class-wpcomplete-public.php:1053` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-wpcomplete-public.php
+++ b/public/class-wpcomplete-public.php
@@ -1053 +1053 @@
+      // FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
       echo json_encode( array( 'redirect' => wp_login_url( $redirect ) ) );
```

---

```
======================================
Round Summary

Target:          wpcomplete
Version:         2.9.5.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 8
Root Cause:      echo "<div class=\"updated\"><p>{$message}</p></div>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
