# Vulnerability Scan Report — `jupiterx-core` v4.50.0

- Generated: 2026-07-29 04:58:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c4d287f4fb9b49ef675c0fcbcaf38ee8c04d9fa5218cdced27ca83cbed1c4106`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/control-panel-2/includes/class-theme-upgrades-downgrades.php:312` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/control-panel-2/includes/class-theme-upgrades-downgrades.php
+++ b/includes/control-panel-2/includes/class-theme-upgrades-downgrades.php
@@ -312 +312 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post($this->api_url . 'update-theme', [
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/raven/includes/modules/forms/classes/ajax-handler.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:raven_form_frontend`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_frontend() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/raven/includes/modules/product-gallery/module.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:jupiterx_product_gallery_get_gallery_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_gallery_items() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jupiterx-core-raven'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/raven/includes/modules/products/module.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:raven_products_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_query() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/widget-area/functions.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jupiterx_add_custom_widget_area`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax jupiterx_core_add_custom_widget_area() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/extensions/raven/includes/core/preset/module.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/raven/includes/core/preset/module.php
+++ b/includes/extensions/raven/includes/core/preset/module.php
@@ -106 +106 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [
```

### ⚫ SSRF — `includes/extensions/raven/includes/modules/forms/fields/recaptcha-v3.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/raven/includes/modules/forms/fields/recaptcha-v3.php
+++ b/includes/extensions/raven/includes/modules/forms/fields/recaptcha-v3.php
@@ -192 +192 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', [
```

### ⚫ SSRF — `includes/extensions/raven/includes/modules/forms/fields/recaptcha.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/raven/includes/modules/forms/fields/recaptcha.php
+++ b/includes/extensions/raven/includes/modules/forms/fields/recaptcha.php
@@ -198 +198 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', [
```

### ⚫ FILE_UPLOAD — `includes/extensions/raven/includes/controls/file-uploader.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/raven/includes/controls/file-uploader.php
+++ b/includes/extensions/raven/includes/controls/file-uploader.php
@@ -182 +182 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### ⚫ XSS — `includes/extensions/raven/includes/modules/payments/widgets/stripe-button.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/raven/includes/modules/payments/widgets/stripe-button.php
+++ b/includes/extensions/raven/includes/modules/payments/widgets/stripe-button.php
@@ -258 +258 @@
+			// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="current_url" value="<?php echo esc_attr( $_SERVER['PHP_SELF'] ); // phpcs:ignore ?>"/>
```

### ⚫ XSS — `includes/popups/popup-templates/frontend.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/popups/popup-templates/frontend.php
+++ b/includes/popups/popup-templates/frontend.php
@@ -195 +195 @@
+			// FIX: esc_html( $data['uniqe_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			id="<?php echo esc_attr( $data['uniqe_id'] ); ?>"
```

---

```
======================================
Round Summary

Target:          jupiterx-core
Version:         4.50.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      $raw_response = wp_remote_post($this->api_url . 'update-theme', [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
