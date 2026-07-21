# Vulnerability Scan Report — `wp-front-end-profile` v1.3.9

- Generated: 2026-07-18 02:01:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a5a3e1d1a371d68038dd691949f1257b9119c9928684a853f8b8daef9153fad5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 35 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1061` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1061 +1061 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1104 +1104 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1105 +1105 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 <h3 data-plan="<?php echo $plan->id ?>"><?php echo esc_html( sprintf( fs_text_x_inline( '%s Plan', 'e.g. Professional Plan', 'x-plan', $api->slug ), $plan->title ) ) ?></h3>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1157` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1157 +1157 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1159` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1159 +1159 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Annually', 'as once a year', 'annually', $api->slug ) ) ?>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1161 +1161 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1211` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1211 +1211 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1242` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1242 +1242 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1245` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1245 +1245 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 html += '<li><label><input name="pricing-<?php echo $plan->id ?>" type="radio" value="' + pricing[i].id + '">' + _formatPrice(pricing[i], billingCycle) + '</label></li>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1288` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1288 +1288 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1294 +1294 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1303` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1303 +1303 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1319` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1319 +1319 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1326` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1326 +1326 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1334 +1334 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1358 +1358 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1395` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1395 +1395 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1457 +1457 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1457 +1457 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1464` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1464 +1464 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1468` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1468 +1468 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1487` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1487 +1487 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1489` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1489 +1489 @@
+// FIX: esc_html( $contrib_profile )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><a href='{$contrib_profile}' target='_blank' rel='noopener noreferrer'><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</a></li>";
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1516` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1516 +1516 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error notice-alt"><p><strong>' . fs_text_inline( 'Error', 'error', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin requires a newer version of PHP.', 'newer-php-required-error', $api->slug );
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1523` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1523 +1523 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1539 +1539 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been tested with your current version of WordPress.', 'not-tested-warning', $api->slug ) . '</p></div>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1541` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1541 +1541 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been marked as compatible with your version of WordPress.', 'not-compatible-warning', $api->slug ) . '</p></div>';
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1566` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1566 +1566 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1588` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1588 +1588 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_cta(
```

### 🟡 XSS — `freemius/includes/fs-plugin-info-dialog.php:1598` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1598 +1598 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_actions_dropdown( $api, null );
```

### 🟡 XSS — `freemius/templates/checkout.php:243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/checkout.php
+++ b/freemius/templates/checkout.php
@@ -243 +243 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src          = base_url + '/?<?php echo http_build_query( $query_params ) ?>#' + encodeURIComponent(document.location.href),
```

### 🟡 XSS — `freemius/templates/contact.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -98 +98 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### 🟡 XSS — `freemius/templates/pricing.php:165` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/pricing.php
+++ b/freemius/templates/pricing.php
@@ -165 +165 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src          = base_url + '/pricing/?<?php echo http_build_query( $query_params ) ?>#' + encodeURIComponent(document.location.href),
```

### 🟡 SSRF — `inc/class-wpfep-captcha-hcaptcha.php:97` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpfep-captcha-hcaptcha.php
+++ b/inc/class-wpfep-captcha-hcaptcha.php
@@ -97 +97 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post('https://hcaptcha.com/siteverify', [
```

### 🟡 SSRF — `inc/class-wpfep-captcha-recaptcha.php:107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpfep-captcha-recaptcha.php
+++ b/inc/class-wpfep-captcha-recaptcha.php
@@ -107 +107 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

## Cross-verified false positives

### ⚫ XSS — `views/reset-pass.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reset-pass.php
+++ b/views/reset-pass.php
@@ -33 +33 @@
+                // FIX: esc_html( $_REQUEST['key'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_attr($_REQUEST['key']);
```

### ⚫ XSS — `views/reset-pass.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reset-pass.php
+++ b/views/reset-pass.php
@@ -37 +37 @@
+			// FIX: esc_html( $_REQUEST['login'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="login" id="user_login" value="<?php echo isset($_REQUEST['login']) ? esc_html(wp_unslash($_REQUEST['login'])) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          wp-front-end-profile
Version:         1.3.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      35  FalsePositives(x-verified): 2
Root Cause:      echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></di
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
