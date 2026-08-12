# Vulnerability Scan Report — `url-shortify` v2.5.1

- Generated: 2026-08-12 05:25:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40a43fb3d6695afb04c832290ca50cea757996a0c567ecb7647bbaf682796e95`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 23 |
| 🔶 axis_review | 9 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 13 |
| ⚫ likely_false_positive | 13 |

> Knowledge base has 53 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1058` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1208` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1239` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1285` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1300` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1316` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1316 +1316 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1323` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1331 +1331 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1355 +1355 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1392` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1392 +1392 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1454 +1454 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1461` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1461 +1461 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1484` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1484 +1484 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1513` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1513 +1513 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error notice-alt"><p><strong>' . fs_text_inline( 'Error', 'error', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin requires a newer version of PHP.', 'newer-php-required-error', $api->slug );
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1520` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1520 +1520 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1536` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1536 +1536 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been tested with your current version of WordPress.', 'not-tested-warning', $api->slug ) . '</p></div>';
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1563` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1563 +1563 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1585` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1585 +1585 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_cta(
```

### 🟡 XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1595` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1595 +1595 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_actions_dropdown( $api, null );
```

### 🟢 HEADER_INJECTION — `lite/includes/API/V1/GroupsRestController.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lite/includes/API/V1/GroupsRestController.php
+++ b/lite/includes/API/V1/GroupsRestController.php
@@ -157 +157 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $total );
```

### 🟢 HEADER_INJECTION — `lite/includes/API/V1/LinksRestController.php:175` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lite/includes/API/V1/LinksRestController.php
+++ b/lite/includes/API/V1/LinksRestController.php
@@ -175 +175 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $total );
```

### 🟢 SQLI — `lite/includes/Admin/DB/Base_DB.php:587` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $where)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/DB/Base_DB.php
+++ b/lite/includes/Admin/DB/Base_DB.php
@@ -587 +587 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_var( $query );
```

### 🔵 LFI — `lite/includes/Admin/Controllers/ImportController.php:298` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Controllers/ImportController.php
+++ b/lite/includes/Admin/Controllers/ImportController.php
@@ -298 +298 @@
+		// FIX: use an allowlist; validate_file($csv_file) and restrict to a known base dir
 		$csv_file = fopen( $csv_file_path, 'r' );
```

### 🔵 XSS — `lite/includes/Admin/Templates/tools.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tools.php
+++ b/lite/includes/Admin/Templates/tools.php
@@ -39 +39 @@
+            // FIX: esc_html( $menu['link'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo $menu['link']; ?>" class="nav-tab wpsf-tab-link <?php if ( $id === $tab ) {
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:192` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -192 +192 @@
+                               // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 no-underline <?php echo 'today' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -196 +196 @@
+                               // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 no-underline <?php echo 'last_7_days' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -200 +200 @@
+                               // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 no-underline <?php echo 'last_30_days' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -204 +204 @@
+                               // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 no-underline <?php echo 'last_60_days' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -208 +208 @@
+                               // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 no-underline <?php echo 'all_time' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -213 +213 @@
+                                    // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                     class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 <?php echo 'custom' === $dashboard_time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/dashboard.php:217` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -217 +217 @@
+                        // FIX: esc_html( $dashboard_time_filter )   /* or esc_attr / wp_kses_post depending on context */
                         <div id="kc-us-dashboard-custom-control" class="<?php echo ( 'custom' === $dashboard_time_filter ) ? '' : 'hidden'; ?> inline-flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 shadow-sm">
```

### ⚪ XSS — `lite/includes/Admin/Templates/group-stats.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/group-stats.php
+++ b/lite/includes/Admin/Templates/group-stats.php
@@ -205 +205 @@
+                                        // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                         class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 <?php echo 'custom' === $time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/group-stats.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/group-stats.php
+++ b/lite/includes/Admin/Templates/group-stats.php
@@ -213 +213 @@
+                        // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                         <div id="kc-us-group-custom-control" class="<?php echo ( 'custom' === $time_filter ) ? '' : 'hidden'; ?> inline-flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 shadow-sm">
```

### ⚪ XSS — `lite/includes/Admin/Templates/link-stats.php:197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -197 +197 @@
+                                        // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                         class="kc-us-filter-pill rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 <?php echo 'custom' === $time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>"
```

### ⚪ XSS — `lite/includes/Admin/Templates/link-stats.php:206` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -206 +206 @@
+                            // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                             <div id="kc-us-clicks-custom-control" class="<?php echo ( 'custom' === $time_filter ) ? '' : 'hidden'; ?> inline-flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 shadow-sm">
```

### ⚪ XSS — `lite/includes/Admin/Templates/tag-stats.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tag-stats.php
+++ b/lite/includes/Admin/Templates/tag-stats.php
@@ -205 +205 @@
+                                        // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                                         class="rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 <?php echo 'custom' === $time_filter ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-700 hover:bg-white/60'; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/tag-stats.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tag-stats.php
+++ b/lite/includes/Admin/Templates/tag-stats.php
@@ -213 +213 @@
+                        // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                         <div id="kc-us-group-custom-control" class="<?php echo ( 'custom' === $time_filter ) ? '' : 'hidden'; ?> inline-flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 shadow-sm">
```

### 🔶 XSS — `libs/fs/templates/debug/plugins-themes-sync.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=all_plugins)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `libs/fs/templates/debug/plugins-themes-sync.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=all_themes)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lite/includes/Admin/Templates/tools.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `libs/fs/config.php:311` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=fs_debug_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lite/includes/Common/GeoLocation.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lite/includes/Common/GeoLocation.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=geoip_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lite/includes/Feedback.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lite/includes/Feedback.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lite/includes/Feedback.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler show_review_notice is [ANY-LOGGED-IN? | HIGH] with guard=review and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `libs/fs/includes/fs-plugin-info-dialog.php:1465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/fs/includes/fs-plugin-info-dialog.php
+++ b/libs/fs/includes/fs-plugin-info-dialog.php
@@ -1465 +1465 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### ⚫ XSS — `lite/includes/Admin/Templates/dashboard.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -222 +222 @@
+                                   // FIX: esc_html( $dashboard_current_start_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $dashboard_current_start_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/dashboard.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/dashboard.php
+++ b/lite/includes/Admin/Templates/dashboard.php
@@ -228 +228 @@
+                                   // FIX: esc_html( $dashboard_current_end_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $dashboard_current_end_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/group-stats.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/group-stats.php
+++ b/lite/includes/Admin/Templates/group-stats.php
@@ -218 +218 @@
+                                   // FIX: esc_html( $current_start_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $current_start_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/group-stats.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/group-stats.php
+++ b/lite/includes/Admin/Templates/group-stats.php
@@ -224 +224 @@
+                                   // FIX: esc_html( $current_end_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $current_end_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/link-stats.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -211 +211 @@
+                                       // FIX: esc_html( $current_start_date )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo esc_attr( $current_start_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/link-stats.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -217 +217 @@
+                                       // FIX: esc_html( $current_end_date )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo esc_attr( $current_end_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/link-stats.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -700 +700 @@
+                       // FIX: esc_html( $time_filter )   /* or esc_attr / wp_kses_post depending on context */
                        data-time-filter="<?php echo esc_attr( $time_filter ); ?>"
```

### ⚫ XSS — `lite/includes/Admin/Templates/link-stats.php:701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -701 +701 @@
+                       // FIX: esc_html( $current_start_date )   /* or esc_attr / wp_kses_post depending on context */
                        data-start-date="<?php echo esc_attr( $current_start_date ); ?>"
```

### ⚫ XSS — `lite/includes/Admin/Templates/link-stats.php:702` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/link-stats.php
+++ b/lite/includes/Admin/Templates/link-stats.php
@@ -702 +702 @@
+                       // FIX: esc_html( $current_end_date )   /* or esc_attr / wp_kses_post depending on context */
                        data-end-date="<?php echo esc_attr( $current_end_date ); ?>"
```

### ⚫ XSS — `lite/includes/Admin/Templates/tag-stats.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tag-stats.php
+++ b/lite/includes/Admin/Templates/tag-stats.php
@@ -218 +218 @@
+                                   // FIX: esc_html( $current_start_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $current_start_date ); ?>" />
```

### ⚫ XSS — `lite/includes/Admin/Templates/tag-stats.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tag-stats.php
+++ b/lite/includes/Admin/Templates/tag-stats.php
@@ -224 +224 @@
+                                   // FIX: esc_html( $current_end_date )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $current_end_date ); ?>" />
```

### ⚫ PHP_OBJECT_INJECTION — `libs/action-scheduler/classes/data-stores/ActionScheduler_wpPostStore.php:1065` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('action-scheduler'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          url-shortify
Version:         2.5.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      50  FalsePositives(x-verified): 13
Root Cause:      echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></di
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
