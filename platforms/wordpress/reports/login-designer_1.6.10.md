# Vulnerability Scan Report — `login-designer` v1.6.10

- Generated: 2026-08-02 09:01:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `236ff3f6968cffc38edbc87d0ac9d26e4c7e79bbb234b873a1ae9d562741ec31`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 28 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/post-smtp-notice/recommend-post-smtp-base.php:363` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/post-smtp-notice/recommend-post-smtp-base.php
+++ b/includes/post-smtp-notice/recommend-post-smtp-base.php
@@ -363 +363 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         error_log( 'POST data: ' . print_r( $_POST, true ) );
```

### 🟡 SSRF — `includes/class-login-designer-features.php:84` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-login-designer-features.php
+++ b/includes/class-login-designer-features.php
@@ -84 +84 @@
+// FIX: wp_http_validate_url( $remote_request ) + host allowlist before the request
 $remote_request = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-login-designer-features.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:login_designer_localize_google_fonts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler download_fonts() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-login-designer-features.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:login_designer_import_json`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax login_designer_import_json() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-login-designer-features.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:login_designer_recaptcha_v3`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_recaptcha_site_and_secret_key() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-login-designer-features.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:login_designer_validate_recaptcha_v2`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax validate_recaptcha_v2() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-login-designer-features.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:login_designer_localize_google_fonts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax download_fonts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1316 +1316 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1331 +1331 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1355 +1355 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1392 +1392 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1454 +1454 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1461 +1461 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1465 +1465 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1484 +1484 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1513 +1513 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error notice-alt"><p><strong>' . fs_text_inline( 'Error', 'error', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin requires a newer version of PHP.', 'newer-php-required-error', $api->slug );
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1520 +1520 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1536 +1536 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been tested with your current version of WordPress.', 'not-tested-warning', $api->slug ) . '</p></div>';
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1563 +1563 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1585 +1585 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_cta(
```

### ⚫ XSS — `includes/freemius/includes/fs-plugin-info-dialog.php:1595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/freemius/includes/fs-plugin-info-dialog.php
@@ -1595 +1595 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_actions_dropdown( $api, null );
```

### ⚫ SSRF — `includes/post-smtp-notice/recommend-post-smtp-base.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/post-smtp-notice/recommend-post-smtp-base.php
+++ b/includes/post-smtp-notice/recommend-post-smtp-base.php
@@ -396 +396 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

### ⚫ XSS — `includes/freemius/includes/class-freemius.php:25375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/class-freemius.php
+++ b/includes/freemius/includes/class-freemius.php
@@ -25375 +25375 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `includes/freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/templates/contact.php
+++ b/includes/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ SSRF — `includes/post-smtp-notice/recommend-post-smtp-admin-notice.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/post-smtp-notice/recommend-post-smtp-admin-notice.php
+++ b/includes/post-smtp-notice/recommend-post-smtp-admin-notice.php
@@ -178 +178 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

---

```
======================================
Round Summary

Target:          login-designer
Version:         1.6.10
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 28
Root Cause:      error_log( 'POST data: ' . print_r( $_POST, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
