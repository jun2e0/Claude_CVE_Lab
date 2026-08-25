# Vulnerability Scan Report — `premmerce-woocommerce-variation-swatches` v1.2.3

- Generated: 2026-08-25 01:32:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4717a840fb6d86af76b8f9696aa7aabe3ab96a31b31dda299de231c8c4b1c9f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 26 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `src/AttributesModel.php:36` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $attribute_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/src/AttributesModel.php
+++ b/src/AttributesModel.php
@@ -36 +36 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_row("SELECT * FROM " . $wpdb->prefix . "premmerce_attributes WHERE attribute_id = '$attribute_id'");
```

### 🔶 XSS — `views/admin/term-types/edit/bicolor.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/term-types/edit/bicolor.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/term-types/edit/color.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Admin/Admin.php:350` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=term_color, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Admin/Admin.php:354` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=term_first_color, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Admin/Admin.php:358` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=term_second_color, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1316 +1316 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1331 +1331 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1355 +1355 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1392 +1392 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1454 +1454 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1461 +1461 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1465 +1465 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1484 +1484 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1513 +1513 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error notice-alt"><p><strong>' . fs_text_inline( 'Error', 'error', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin requires a newer version of PHP.', 'newer-php-required-error', $api->slug );
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1520 +1520 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1536 +1536 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been tested with your current version of WordPress.', 'not-tested-warning', $api->slug ) . '</p></div>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1563 +1563 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1585 +1585 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_cta(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1595 +1595 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_actions_dropdown( $api, null );
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25419 +25419 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

---

```
======================================
Round Summary

Target:          premmerce-woocommerce-variation-swatches
Version:         1.2.3
Finding:         sqli via wpdb->get_row
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 26
Root Cause:      return $wpdb->get_row("SELECT * FROM " . $wpdb->prefix . "premmerce_attributes W
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
