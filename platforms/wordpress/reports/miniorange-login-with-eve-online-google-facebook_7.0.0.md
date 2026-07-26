# Vulnerability Scan Report — `miniorange-login-with-eve-online-google-facebook` v7.0.0

- Generated: 2026-07-26 02:48:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cfea6a1c2a7bd864854cf95ff5d8eb8fd115217bb94da4055e08a7d0483d8667`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `class-mooauth.php:743` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-mooauth.php
+++ b/class-mooauth.php
@@ -743 +743 @@
+// FIX: wp_http_validate_url( $content ) + host allowlist before the request
 $content = wp_remote_get( $discovery_endpoint, array( 'sslverify' => MO_OAuth_Utils::get_ssl_verify_setting( $discovery_endpoint ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/partials/notice/class-mo-oauth-admin-notice.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mo_dismiss_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/partials/mo_plugins/src/class-mo-rest-api-advertisement.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:test_api_security`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax test_api_security() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/partials/mo_plugins/src/class-mo-rest-api-advertisement.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mo_rest_api_plugin_adv_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mo_rest_api_dissmiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `class-mooauth.php:1000` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-mooauth.php
+++ b/class-mooauth.php
@@ -1000 +1000 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### ⚫ XSS — `admin/partials/addons/class-mo-oauth-client-addons.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/addons/class-mo-oauth-client-addons.php
+++ b/admin/partials/addons/class-mo-oauth-client-addons.php
@@ -210 +210 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <a  id="mobacktoaccountsetup_addon" class="mo_oauth_hidden" href="<?php echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr( add_query_arg( array( 'tab' => 'account' ), sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>">Back</a>
```

### ⚫ XSS — `admin/partials/class-mo-oauth-client-admin-menu.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-mo-oauth-client-admin-menu.php
+++ b/admin/partials/class-mo-oauth-client-admin-menu.php
@@ -205 +205 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			href="<?php echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr( add_query_arg( array( 'tab' => 'troubleshoot' ), sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><span>
```

### ⚫ XSS — `admin/partials/class-mo-oauth-client-admin-menu.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-mo-oauth-client-admin-menu.php
+++ b/admin/partials/class-mo-oauth-client-admin-menu.php
@@ -373 +373 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a id="goregister" class="mo_oauth_hidden" href="<?php /*WordPress.Security.NonceVerification.Recommended, Ignoring nonce verification because we are fetching data from URL and not on form submission.*/ echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr( add_query_arg( array( 'tab' => 'config' ), sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>">
```

### ⚫ XSS — `admin/partials/troubleshoot/class-mo-oauth-client-troubleshoot.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/troubleshoot/class-mo-oauth-client-troubleshoot.php
+++ b/admin/partials/troubleshoot/class-mo-oauth-client-troubleshoot.php
@@ -80 +80 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<blockquote class="mo_oauth_blackquote mo_oauth_paragraph_div mo_oauth_x_troubleshoot_1">No Applications is configured. Please configure the application in the <b><a class="mo_oauth_x_troubleshoot_2" href="<?php echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr( add_query_arg( array( 'tab' => 'config' ), sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Configure OAuth', 'miniorange-login-with-eve-online-google-facebook' ); ?></a></b> tab. </blockquote>
```

### ⚫ XSS — `class-mooauth-widget.php:994` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-mooauth-widget.php
+++ b/class-mooauth-widget.php
@@ -994 +994 @@
+				// FIX: esc_html( $_REQUEST['error_description'] )   /* or esc_attr / wp_kses_post depending on context */
 				exit( esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['error_description'] ) ) ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Ignoring nonce verification because we are fetching data from URL and not on form submission.
```

### ⚫ XSS — `class-mooauth-widget.php:997` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-mooauth-widget.php
+++ b/class-mooauth-widget.php
@@ -997 +997 @@
+				// FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 				exit( esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['error'] ) ) ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Ignoring nonce verification because we are fetching data from URL and not on form submission.
```

---

```
======================================
Round Summary

Target:          miniorange-login-with-eve-online-google-facebook
Version:         7.0.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 7
Root Cause:      $content = wp_remote_get( $discovery_endpoint, array( 'sslverify' => MO_OAuth_Ut
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
