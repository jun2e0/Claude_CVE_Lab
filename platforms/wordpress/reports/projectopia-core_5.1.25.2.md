# Vulnerability Scan Report — `projectopia-core` v5.1.25.2

- Generated: 2026-07-18 02:09:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89e25c8a09297f0346948cbd550409f972f58b8174a5ec743e2987afb4483259`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 31 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 42 |

## Findings (candidates / confirmed)

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1058` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1102` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1102 +1102 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 <h3 data-plan="<?php echo $plan->id ?>"><?php echo esc_html( sprintf( fs_text_x_inline( '%s Plan', 'e.g. Professional Plan', 'x-plan', $api->slug ), $plan->title ) ) ?></h3>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1156` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1156 +1156 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Annually', 'as once a year', 'annually', $api->slug ) ) ?>';
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1208` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1239` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1242` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1242 +1242 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 html += '<li><label><input name="pricing-<?php echo $plan->id ?>" type="radio" value="' + pricing[i].id + '">' + _formatPrice(pricing[i], billingCycle) + '</label></li>';
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1285` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1300` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1316` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1316 +1316 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1323` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1331 +1331 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1355 +1355 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1392` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1392 +1392 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1454 +1454 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1454 +1454 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1461` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1461 +1461 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1465` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1465 +1465 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1484` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1484 +1484 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### 🟡 XSS — `assets/freemius/includes/fs-plugin-info-dialog.php:1486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/fs-plugin-info-dialog.php
+++ b/assets/freemius/includes/fs-plugin-info-dialog.php
@@ -1486 +1486 @@
+// FIX: esc_html( $contrib_profile )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><a href='{$contrib_profile}' target='_blank' rel='noopener noreferrer'><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</a></li>";
```

### 🟡 SSRF — `includes/functions/admin/admin_functions.php:944` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/admin/admin_functions.php
+++ b/includes/functions/admin/admin_functions.php
@@ -944 +944 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_get( $recaptcha_url . '?secret=' . $recaptcha_secret . '&response=' . $recaptcha_token );
```

### 🟡 SSRF — `includes/functions/admin/admin_functions.php:1123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/admin/admin_functions.php
+++ b/includes/functions/admin/admin_functions.php
@@ -1123 +1123 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_get( $recaptcha_url . '?secret=' . $recaptcha_secret . '&response=' . $recaptcha_token );
```

### 🟡 SSRF — `includes/functions/forms/forms_functions.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/forms/forms_functions.php
+++ b/includes/functions/forms/forms_functions.php
@@ -40 +40 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_get( $recaptcha_url . '?secret=' . $recaptcha_secret . '&response=' . $recaptcha_token );
```

### 🟡 SSRF — `includes/functions/forms/forms_functions.php:161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/forms/forms_functions.php
+++ b/includes/functions/forms/forms_functions.php
@@ -161 +161 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_get( $recaptcha_url . '?secret=' . $recaptcha_secret . '&response=' . $recaptcha_token );
```

### 🟡 LFI — `includes/functions/invoice/invoice_functions.php:2208` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/invoice/invoice_functions.php
+++ b/includes/functions/invoice/invoice_functions.php
@@ -2208 +2208 @@
+// FIX: use an allowlist; validate_file($invoice) and restrict to a known base dir
 echo readfile( $invoice );
```

### 🟡 SSRF — `includes/functions/invoice/invoice_functions.php:2293` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/invoice/invoice_functions.php
+++ b/includes/functions/invoice/invoice_functions.php
@@ -2293 +2293 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.escrow.com/2017-09-01/transaction', array(
```

### 🟡 SSRF — `includes/functions/invoice/invoice_functions.php:2355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/invoice/invoice_functions.php
+++ b/includes/functions/invoice/invoice_functions.php
@@ -2355 +2355 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://api.escrow.com/2017-09-01/transaction/' . $id, array(
```

### 🟡 SSRF — `includes/functions/leads/leads_functions.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions/leads/leads_functions.php
+++ b/includes/functions/leads/leads_functions.php
@@ -18 +18 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_get( $recaptcha_url . '?secret=' . $recaptcha_secret . '&response=' . $recaptcha_token );
```

### ⚪ XSS — `assets/freemius/includes/class-freemius.php:25423` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/includes/class-freemius.php
+++ b/assets/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚪ XSS — `assets/freemius/templates/contact.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/freemius/templates/contact.php
+++ b/assets/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/notifications/notification_functions.php:444` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pto_clear_all_client_nf`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax pto_clear_all_client_nf() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/frontend/fe/invoice.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/invoice.php
+++ b/includes/frontend/fe/invoice.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/fe/invoice2.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/invoice2.php
+++ b/includes/frontend/fe/invoice2.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/fe/invoice3.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/invoice3.php
+++ b/includes/frontend/fe/invoice3.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/fe/invoice_redirect.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/invoice_redirect.php
+++ b/includes/frontend/fe/invoice_redirect.php
@@ -6 +6 @@
+// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 } elseif ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'print' ) {
```

### ⚫ XSS — `includes/frontend/fe/project.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/project.php
+++ b/includes/frontend/fe/project.php
@@ -59 +59 @@
+	// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( isset( $_GET['pto-page'] ) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'contract-print' ) {
```

### ⚫ XSS — `includes/frontend/fe/quote.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/quote.php
+++ b/includes/frontend/fe/quote.php
@@ -74 +74 @@
+// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( isset( $_GET['pto-page'] ) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'print' ) {
```

### ⚫ XSS — `includes/frontend/fe/reset.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/fe/reset.php
+++ b/includes/frontend/fe/reset.php
@@ -27 +27 @@
+				// FIX: esc_html( $_GET['h'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_attr( sanitize_text_field( wp_unslash( $_GET['h'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/frontend/inc/invoice.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/invoice.php
+++ b/includes/frontend/inc/invoice.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/inc/invoice2.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/invoice2.php
+++ b/includes/frontend/inc/invoice2.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/inc/invoice3.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/invoice3.php
+++ b/includes/frontend/inc/invoice3.php
@@ -3 +3 @@
+// FIX: esc_html( $p_mode )   /* or esc_attr / wp_kses_post depending on context */
 $p_mode = isset( $_GET['mode'] ) ? sanitize_text_field(wp_unslash($_GET['mode'])) : 'print';
```

### ⚫ XSS — `includes/frontend/inc/invoice_redirect.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/invoice_redirect.php
+++ b/includes/frontend/inc/invoice_redirect.php
@@ -6 +6 @@
+// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 } elseif ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'print' ) {
```

### ⚫ XSS — `includes/frontend/inc/project.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/project.php
+++ b/includes/frontend/inc/project.php
@@ -64 +64 @@
+	// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( isset( $_GET['pto-page'] ) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'contract-print' ) {
```

### ⚫ XSS — `includes/frontend/inc/quote.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/quote.php
+++ b/includes/frontend/inc/quote.php
@@ -80 +80 @@
+// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( isset( $_GET['pto-page'] ) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'print' ) {
```

### ⚫ XSS — `includes/frontend/inc/reset.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/reset.php
+++ b/includes/frontend/inc/reset.php
@@ -58 +58 @@
+						  // FIX: esc_html( $_GET['h'] )   /* or esc_attr / wp_kses_post depending on context */
 						  echo esc_attr(sanitize_text_field(wp_unslash($_GET['h']))); ?>" />
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -66 +66 @@
+		// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty($_GET['pto-page']) && ! is_singular('cqpim_tasks') && ! is_singular('cqpim_support') && ! is_singular('cqpim_bug') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(get_the_permalink($client_dash)); ?>"><i class="fa fa-tachometer" aria-hidden="true"></i><?php esc_html_e('Dashboard', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -71 +71 @@
+		// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'messages' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'messages', get_the_permalink($client_dash))); ?>"><i class="fa fa-envelope" aria-hidden="true"></i><?php esc_html_e('Messages', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -76 +76 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'quotes' || is_singular('cqpim_quote') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'quotes', get_the_permalink($client_dash))); ?>"><i class="fa fa-file-text" aria-hidden="true"></i><?php esc_html_e('Quotes / Estimates', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -80 +80 @@
+		// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'projects' || is_singular('cqpim_project') || is_singular('cqpim_tasks') || is_singular('cqpim_bug') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'projects', get_the_permalink($client_dash))); ?>"><i class="fa fa-th" aria-hidden="true"></i><?php esc_html_e('Projects', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -84 +84 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'support' || is_singular('cqpim_support') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'support', get_the_permalink($client_dash))); ?>"><i class="fa fa-life-ring" aria-hidden="true"></i><?php esc_html_e('Support Tickets', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -89 +89 @@
-			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'faq' || is_singular('cqpim_faq') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'faq', get_the_permalink($client_dash))); ?>"><i class="fa fa-question-circle" aria-hidden="true"></i><?php esc_html_e('FAQ', 'projectopia-core'); ?></a><span class="selected"></span></li>    
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
+			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'faq' || is_singular('cqpim_faq') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'faq', get_the_permalink($client_dash))); ?>"><i class="fa fa-question-circle" aria-hidden="true"></i><?php esc_html_e('FAQ', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -94 +94 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'invoices' || is_singular('cqpim_invoice') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'invoices', get_the_permalink($client_dash))); ?>"><i class="fa fa-credit-card-alt" aria-hidden="true"></i><?php esc_html_e('Invoices', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -99 +99 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'quote_form' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg('pto-page', 'quote_form', get_the_permalink($client_dash))); ?>"><i class="fa fa-angle-double-right" aria-hidden="true"></i><?php esc_html_e('Request a Quote', 'projectopia-core'); ?></a><span class="selected"></span></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -111 +111 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'info' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -123 +123 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'contract' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -132 +132 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'updates' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -141 +141 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'milestones' || is_singular('cqpim_tasks') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -153 +153 @@
+				// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 				if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'bugs' || is_singular('cqpim_bug') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -163 +163 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'messages' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -172 +172 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'files' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -182 +182 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'invoices' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -192 +192 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'invoices' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -208 +208 @@
+				// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 				if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'info' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -220 +220 @@
+				// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 				if ( ! empty($_GET['pto-page']) && sanitize_text_field(wp_unslash($_GET['pto-page'])) == 'contract' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -229 +229 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'updates' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -238 +238 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'milestones' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -250 +250 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'bugs' || is_singular('cqpim_bug') ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -260 +260 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'messages' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -269 +269 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'files' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -279 +279 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'invoices' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -289 +289 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty($_GET['sub']) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'invoices' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -306 +306 @@
+			// FIX: esc_html( $_GET['pto-page'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( isset( $_GET['pto-page'] ) && ! isset( $_GET['sub'] ) && ( 'quote' === sanitize_text_field(wp_unslash($_GET['pto-page'])) ) ) { echo 'active'; } ?>"> <?php esc_html_e('QUOTE MENU', 'projectopia-core'); ?></li>
```

### ⚫ XSS — `includes/frontend/inc/sidebar.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/inc/sidebar.php
+++ b/includes/frontend/inc/sidebar.php
@@ -309 +309 @@
+			// FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! empty( $_GET['sub'] ) && sanitize_text_field(wp_unslash($_GET['sub'])) == 'messages' ) { echo ' active'; } ?>"><a href="<?php echo esc_url(add_query_arg(
```

---

```
======================================
Round Summary

Target:          projectopia-core
Version:         5.1.25.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      34  FalsePositives(x-verified): 42
Root Cause:      echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></di
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
