# Vulnerability Scan Report — `sprout-clients` v3.2.4

- Generated: 2026-08-21 11:51:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a7907f099e921311fcee3d3facae16311802d2f81c57dd75c5b867c16e6273f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 24 |
| 🔶 axis_review | 11 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 8 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `controllers/admin/_Settings.php:279` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/admin/_Settings.php
+++ b/controllers/admin/_Settings.php
@@ -279 +279 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<a href="'.$url.'" class="nav-tab'.$current.'" id="si_options_tab_'.$data['slug'].'">'.$new_title.'</a>';
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1061` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1061 +1061 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1104 +1104 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1157` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1157 +1157 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1161 +1161 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1211` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1211 +1211 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1242` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1242 +1242 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1288` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1288 +1288 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1294 +1294 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1303` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1303 +1303 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1319` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1319 +1319 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1326` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1326 +1326 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1334 +1334 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 title="<?php echo $api->last_updated; ?>">
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1355 +1355 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->tested; ?>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1379 +1379 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/plugins/<?php echo $api->slug; ?>/"><?php fs_esc_html_echo_inline( 'WordPress.org Plugin Page', 'wp-org-plugin-page', $api->slug ) ?>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1441` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1441 +1441 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 href="https://wordpress.org/support/view/plugin-reviews/<?php echo $api->slug; ?>?filter=<?php echo $key; ?>"
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1448` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1448 +1448 @@
+// FIX: esc_html( $stars_label )   /* or esc_attr / wp_kses_post depending on context */
 ) ) ?>"><?php echo $stars_label ?></a></span>
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1471` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1471 +1471 @@
+// FIX: esc_html( $contrib_username )   /* or esc_attr / wp_kses_post depending on context */
 echo "<li><img src='https://wordpress.org/grav-redirect.php?user={$contrib_username}&amp;s=36' width='18' height='18' />{$contrib_username}</li>";
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1489` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1489 +1489 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-warning"><p>' . '<strong>' . fs_text_inline( 'Warning', 'warning', $api->slug ) . ':</strong> ' . fs_text_inline( 'This plugin has not been tested with your current version of WordPress.', 'not-tested-warning', $api->slug ) . '</p></div>';
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1516` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1516 +1516 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1538` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1538 +1538 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_cta(
```

### 🟡 XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1548 +1548 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_actions_dropdown( $api, null );
```

### 🟡 XSS — `controllers/updates/freemius-sdk/templates/checkout.php:242` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/templates/checkout.php
+++ b/controllers/updates/freemius-sdk/templates/checkout.php
@@ -242 +242 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src          = base_url + '/?<?php echo http_build_query( $query_params ) ?>#' + encodeURIComponent(document.location.href),
```

### 🟡 XSS — `controllers/updates/freemius-sdk/templates/contact.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/templates/contact.php
+++ b/controllers/updates/freemius-sdk/templates/contact.php
@@ -98 +98 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### 🟡 XSS — `controllers/updates/freemius-sdk/templates/pricing.php:164` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/templates/pricing.php
+++ b/controllers/updates/freemius-sdk/templates/pricing.php
@@ -164 +164 @@
+// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 src          = base_url + '/pricing/?<?php echo http_build_query( $query_params ) ?>#' + encodeURIComponent(document.location.href),
```

### 🟢 RCE — `controllers/_Controller.php:225` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args/$view)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/controllers/_Controller.php
+++ b/controllers/_Controller.php
@@ -225 +225 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 if ( ! empty( $args ) ) { extract( $args ); }
```

### 🟢 LFI — `controllers/_Controller.php:227` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args/$view)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/controllers/_Controller.php
+++ b/controllers/_Controller.php
@@ -227 +227 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include $file;
```

### 🟢 XSS — `template-tags/forms.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/template-tags/forms.php
+++ b/template-tags/forms.php
@@ -154 +154 @@
+// FIX: esc_html( $data['output'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $data['output'] // not escaped ?>
```

### 🟢 XSS — `template-tags/forms.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/template-tags/forms.php
+++ b/template-tags/forms.php
@@ -159 +159 @@
+// FIX: esc_html( $data['description'] )   /* or esc_attr / wp_kses_post depending on context */
 <p class="description help_block"><?php echo $data['description'] ?></p>
```

### 🟢 XSS — `template-tags/forms.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/template-tags/forms.php
+++ b/template-tags/forms.php
@@ -176 +176 @@
+// FIX: esc_html( $classes )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'sa_form_field_classes', $classes, $data );
```

### 🟢 XSS — `template-tags/sprout-clients.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $client_id)]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/template-tags/sprout-clients.php
+++ b/template-tags/sprout-clients.php
@@ -23 +23 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 <?php printf( '<span class="sc_type button button-large current_type" title="%1$s"><b>%2$s</b>&nbsp;<span class="dashicons dashicons-arrow-down"></span></span>', sc__( 'Change Type of Client' ), $current_type->name ); ?>
```

### 🔵 RCE — `controllers/admin/_Settings.php:218` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/_Settings.php
+++ b/controllers/admin/_Settings.php
@@ -218 +218 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $tab_args['callback'] ) + allowlist
 					call_user_func_array( $tab_args['callback'], array() );
```

### 🔵 AUTH_BYPASS — `controllers/api/JSON_API.php:160` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches loose_secret_compare, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/api/JSON_API.php
+++ b/controllers/api/JSON_API.php
@@ -160 +160 @@
+				// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 				if ( $hash == $_REQUEST['signature'] ) {
```

### 🔵 XSS — `controllers/clients/Clients_AJAX.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/clients/Clients_AJAX.php
+++ b/controllers/clients/Clients_AJAX.php
@@ -221 +221 @@
+		// FIX: esc_html( $_REQUEST['client_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		print sc_get_type_select( $_REQUEST['client_id'] );
```

### 🔵 XSS — `controllers/clients/Clients_AJAX.php:288` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/clients/Clients_AJAX.php
+++ b/controllers/clients/Clients_AJAX.php
@@ -288 +288 @@
+		// FIX: esc_html( $client )   /* or esc_attr / wp_kses_post depending on context */
 		print SC_Clients_Admin_Meta_Boxes::show_people_meta_box( $client->get_post() );
```

### 🔵 XSS — `controllers/clients/Clients_AJAX.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/clients/Clients_AJAX.php
+++ b/controllers/clients/Clients_AJAX.php
@@ -343 +343 @@
+		// FIX: esc_html( $client )   /* or esc_attr / wp_kses_post depending on context */
 		print SC_Clients_Admin_Meta_Boxes::show_people_meta_box( $client->get_post() );
```

### 🔵 CONTENT_DELETE — `controllers/records/Internal_Records.php:199` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/records/Internal_Records.php
+++ b/controllers/records/Internal_Records.php
@@ -199 +199 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			wp_delete_post( $record_id, true );
```

### 🔵 OPTIONS_WRITE — `controllers/updates/Free_License.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/Free_License.php
+++ b/controllers/updates/Free_License.php
@@ -115 +115 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( self::LICENSE_KEY_OPTION, $license_response->license_key );
```

### 🔵 OPTIONS_WRITE — `controllers/updates/Free_License.php:116` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/Free_License.php
+++ b/controllers/updates/Free_License.php
@@ -116 +116 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( self::LICENSE_UID_OPTION, $license_response->uid );
```

### ⚪ CONTENT_DELETE — `controllers/records/Internal_Records.php:136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/records/Internal_Records.php
+++ b/controllers/records/Internal_Records.php
@@ -136 +136 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			wp_delete_post( $record_id, true );
```

### ⚪ CONTENT_DELETE — `controllers/records/Internal_Records.php:153` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/records/Internal_Records.php
+++ b/controllers/records/Internal_Records.php
@@ -153 +153 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_post( $record_id, true );
```

### ⚪ SSRF — `controllers/updates/freemius-sdk/includes/class-freemius.php:23850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/class-freemius.php
+++ b/controllers/updates/freemius-sdk/includes/class-freemius.php
@@ -23850 +23850 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post( $url, $request );
```

### 🔶 XSS — `controllers/updates/freemius-sdk/templates/debug/plugins-themes-sync.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=all_plugins)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `controllers/updates/freemius-sdk/templates/debug/plugins-themes-sync.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=all_themes)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/meta-boxes/clients/submit.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/meta-boxes/clients/submit.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/meta-boxes/engagements/submit.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/meta-boxes/engagements/submit.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/admin/meta-boxes/messages/messages.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/clients/Clients_Tax.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/updates/freemius-sdk/config.php:307` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=fs_debug_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `controllers/api/JSON_API.php:160` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REQUEST in authenticate_request - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `controllers/records/Internal_Records.php:233` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler maybe_update_private_note is [NO-GUARD | HIGH] with guard=wp_ajax_si_edit_private_note and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `controllers/api/JSON_API.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/api/JSON_API.php
+++ b/controllers/api/JSON_API.php
@@ -125 +125 @@
+// FIX: esc_html( $token )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $token );
```

### ⚫ XSS — `controllers/clients/Clients_AJAX.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/clients/Clients_AJAX.php
+++ b/controllers/clients/Clients_AJAX.php
@@ -118 +118 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `controllers/updates/Free_License.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/Free_License.php
+++ b/controllers/updates/Free_License.php
@@ -126 +126 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php:1452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
+++ b/controllers/updates/freemius-sdk/includes/fs-plugin-info-dialog.php
@@ -1452 +1452 @@
+// FIX: esc_html( $ratecount )   /* or esc_attr / wp_kses_post depending on context */
 <span class="counter-count"><?php echo number_format_i18n( $ratecount ); ?></span>
```

### ⚫ SSRF — `controllers/updates/freemius-sdk/includes/class-freemius.php:23866` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/updates/freemius-sdk/includes/class-freemius.php
+++ b/controllers/updates/freemius-sdk/includes/class-freemius.php
@@ -23866 +23866 @@
+                            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                             $response           = wp_remote_post( $url, $request );
```

### ⚫ XSS — `controllers/records/Internal_Records.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/records/Internal_Records.php
+++ b/controllers/records/Internal_Records.php
@@ -277 +277 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          sprout-clients
Version:         3.2.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      53  FalsePositives(x-verified): 6
Root Cause:      echo '<a href="'.$url.'" class="nav-tab'.$current.'" id="si_options_tab_'.$data[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
