# Vulnerability Scan Report — `instagram-widget-by-wpzoom` v2.3.6

- Generated: 2026-08-12 06:15:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c21638cad8b23c8c7b54139337214040787654faacac1613345c2e81f3b36d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 9 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpzoom-instagram-widget-settings.php:344` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpz-insta_connect-user`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_connect_user() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpzoom-instagram-widget-settings.php:347` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpz-insta_connect_business-account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_connect_business_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpzoom-instagram-widget-settings.php:350` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpz-insta_dismiss-cron-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_dismiss_cron_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-wpzoom-instagram-widget-settings.php:3304` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_connect_business_account is [ANY-LOGGED-IN? | HIGH+SENSITIVE] with guard=ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:1607` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -1607 +1607 @@
+						// FIX: esc_html( $feed_title )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="post_title" size="30" value="<?php echo esc_attr( ! empty( $feed_title ) ? $feed_title : sprintf( __( 'Instagram Feed #%d', 'instagram-widget-by-wpzoom' ), $post->ID ) ); ?>" id="title" spellcheck="true" autocomplete="off" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2671 +2671 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_product-links-popover-title" class="preview-exclude" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_product-links-popover-title', true ) ?: __( 'Related products', 'instagram-widget-by-wpzoom' ) ); ?>" placeholder="<?php esc_attr_e( 'Related products', 'instagram-widget-by-wpzoom' ); ?>" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2690 +2690 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_buy-now-text" class="preview-exclude" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_buy-now-text', true ) ?: __( 'Buy now', 'instagram-widget-by-wpzoom' ) ); ?>" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2748` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2748 +2748 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_product-icon-size" id="_wpz-insta_product-icon-size" class="preview-exclude" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_product-icon-size', true ) ?: '36px' ); ?>" placeholder="36px" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2754 +2754 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_product-icon-bg" id="_wpz-insta_product-icon-bg" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_product-icon-bg', true ) ?: '#333333' ); ?>" size="8" class="wpz-insta_color-picker wp-color-picker preview-exclude" data-default-color="#333333" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2760` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2760 +2760 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_product-icon-color" id="_wpz-insta_product-icon-color" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_product-icon-color', true ) ?: '#ffffff' ); ?>" size="8" class="wpz-insta_color-picker wp-color-picker preview-exclude" data-default-color="#ffffff" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2777` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2777 +2777 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_buy-now-bg" id="_wpz-insta_buy-now-bg" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_buy-now-bg', true ) ?: get_post_meta( $post->ID, '_wpz-insta_add-to-cart-bg', true ) ?: '#111111' ); ?>" size="8" class="wpz-insta_color-picker wp-color-picker preview-exclude" data-default-color="#111111" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2783 +2783 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_buy-now-color" id="_wpz-insta_buy-now-color" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_buy-now-color', true ) ?: get_post_meta( $post->ID, '_wpz-insta_add-to-cart-color', true ) ?: '#ffffff' ); ?>" size="8" class="wpz-insta_color-picker wp-color-picker preview-exclude" data-default-color="#ffffff" />
```

### ⚫ XSS — `includes/class-wpzoom-instagram-widget-settings.php:2789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpzoom-instagram-widget-settings.php
+++ b/includes/class-wpzoom-instagram-widget-settings.php
@@ -2789 +2789 @@
+											// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="text" name="_wpz-insta_buy-now-hover-bg" id="_wpz-insta_buy-now-hover-bg" value="<?php echo esc_attr( get_post_meta( $post->ID, '_wpz-insta_buy-now-hover-bg', true ) ?: get_post_meta( $post->ID, '_wpz-insta_add-to-cart-hover-bg', true ) ?: '#3496ff' ); ?>" size="8" class="wpz-insta_color-picker wp-color-picker preview-exclude" data-default-color="#3496ff" />
```

---

```
======================================
Round Summary

Target:          instagram-widget-by-wpzoom
Version:         2.3.6
Finding:         broken_access_control via authed-ajax:wpz-insta_connect-user
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 9
Root Cause:      wp_ajax_wpz-insta_connect-user -> ajax_connect_user()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
