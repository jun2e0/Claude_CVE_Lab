# Vulnerability Scan Report — `membership-for-woocommerce` v3.1.1

- Generated: 2026-07-17 16:22:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1b8ae88f643f4e7356da9272d9b545aa3d2b1be40edb54ebf9cd4765629fbe3`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 14 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-membership-for-woocommerce-admin.php:4718` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-membership-for-woocommerce-admin.php
+++ b/admin/class-membership-for-woocommerce-admin.php
@@ -4718 +4718 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_get(
```

### 🟡 SSRF — `includes/class-membership-for-woocommerce-talk-to-expert-form.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-membership-for-woocommerce-talk-to-expert-form.php
+++ b/includes/class-membership-for-woocommerce-talk-to-expert-form.php
@@ -286 +286 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::wps_mfw_get_hubspot_endpoint(), self::wps_mfw_get_hubspot_request_args( $sanitized_data ) );
```

### 🟡 SSRF — `public/class-membership-for-woocommerce-public.php:5117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-membership-for-woocommerce-public.php
+++ b/public/class-membership-for-woocommerce-public.php
@@ -5117 +5117 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response            = wp_remote_get(
```

### 🟡 SSRF — `public/class-membership-for-woocommerce-public.php:5174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-membership-for-woocommerce-public.php
+++ b/public/class-membership-for-woocommerce-public.php
@@ -5174 +5174 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response           = wp_remote_get(
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -181 +181 @@
+// FIX: json_decode($prod_ids) OR unserialize($prod_ids, ['allowed_classes' => false])
 $prod_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_ids'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:199` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -199 +199 @@
+// FIX: json_decode($cat_ids) OR unserialize($cat_ids, ['allowed_classes' => false])
 $cat_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_categories'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:220` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -220 +220 @@
+// FIX: json_decode($tag_ids) OR unserialize($tag_ids, ['allowed_classes' => false])
 $tag_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_tags'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:241` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -241 +241 @@
+// FIX: json_decode($post_ids) OR unserialize($post_ids, ['allowed_classes' => false])
 $post_ids = maybe_unserialize( $membership_plan['wps_membership_plan_post_target_ids'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:257` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -257 +257 @@
+// FIX: json_decode($cat_ids) OR unserialize($cat_ids, ['allowed_classes' => false])
 $cat_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_post_categories'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:273` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -273 +273 @@
+// FIX: json_decode($tag_ids) OR unserialize($tag_ids, ['allowed_classes' => false])
 $tag_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_post_tags'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:292` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -292 +292 @@
+// FIX: json_decode($post_ids) OR unserialize($post_ids, ['allowed_classes' => false])
 $post_ids = maybe_unserialize( $membership_plan['wps_membership_plan_page_target_ids'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:310` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -310 +310 @@
+// FIX: json_decode($post_ids) OR unserialize($post_ids, ['allowed_classes' => false])
 $post_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_disc_ids'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:329` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -329 +329 @@
+// FIX: json_decode($cat_ids) OR unserialize($cat_ids, ['allowed_classes' => false])
 $cat_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_disc_categories'] );
```

### 🟡 DESERIALIZE — `public/partials/templates/wps-membership-details-tab.php:346` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/templates/wps-membership-details-tab.php
+++ b/public/partials/templates/wps-membership-details-tab.php
@@ -346 +346 @@
+// FIX: json_decode($tag_ids) OR unserialize($tag_ids, ['allowed_classes' => false])
 $tag_ids = maybe_unserialize( $membership_plan['wps_membership_plan_target_disc_tags'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-membership-for-woocommerce-onboarding-steps.php:133` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mfw_skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wps_mfw_skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-membership-for-woocommerce-onboarding-steps.php:132` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mfw_skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wps_mfw_skip_onboarding_popup() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `public/woocommerce/templates/myaccount/form-login.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/woocommerce/templates/myaccount/form-login.php
+++ b/public/woocommerce/templates/myaccount/form-login.php
@@ -43 +43 @@
+				// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['username'] ) ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `public/woocommerce/templates/myaccount/form-login.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/woocommerce/templates/myaccount/form-login.php
+++ b/public/woocommerce/templates/myaccount/form-login.php
@@ -79 +79 @@
+					// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['username'] ) ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `public/woocommerce/templates/myaccount/form-login.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/woocommerce/templates/myaccount/form-login.php
+++ b/public/woocommerce/templates/myaccount/form-login.php
@@ -86 +86 @@
+				// FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['email'] ) ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

---

```
======================================
Round Summary

Target:          membership-for-woocommerce
Version:         3.1.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 3
Root Cause:      $response   = wp_remote_get(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
