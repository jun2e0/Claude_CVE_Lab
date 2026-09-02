# Vulnerability Scan Report — `wp-sendfox` v1.3.1

- Generated: 2026-09-02 07:18:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a10f1391822b00f423a408693ff1a362ed16d41654baf0232ce11ace3e1b3ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 27 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-sendfox-admin.php:386` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -386 +386 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][enabled]"
```

### 🟠 XSS — `wp-sendfox-admin.php:389` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -389 +389 @@
-                                echo ( !empty( $options[ $integration ]['enabled'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['enabled'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:393` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -393 +393 @@
+                            // FIX: esc_html( $all_integrations[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
                             <p class="hint"><?php echo sprintf( __( 'Enable the %s integration? This will add a sign-up checkbox to the form.', 'sf4wp' ), $all_integrations[ $integration ]['title'] ); ?></p>
```

### 🟠 XSS — `wp-sendfox-admin.php:404` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -404 +404 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][implicit]"
```

### 🟠 XSS — `wp-sendfox-admin.php:407` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -407 +407 @@
-                                echo ( !empty( $options[ $integration ]['implicit'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['implicit'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:424` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -424 +424 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][prechecked]"
```

### 🟠 XSS — `wp-sendfox-admin.php:427` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -427 +427 @@
-                                echo ( !empty( $options[ $integration ]['prechecked'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['prechecked'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:453` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -453 +453 @@
+                                    // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                     echo '<select name="gb_sf4wp_options[' . $integration . '][list]" class="widefat">';
```

### 🟠 XSS — `wp-sendfox-admin.php:488` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -488 +488 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][label]"
```

### 🟠 XSS — `wp-sendfox-admin.php:506` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -506 +506 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][css]"
```

### 🟠 XSS — `wp-sendfox-admin.php:509` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -509 +509 @@
-                                echo ( !empty( $options[ $integration ]['css'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['css'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:526` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -526 +526 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][approved_check]"
```

### 🟠 XSS — `wp-sendfox-admin.php:529` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -529 +529 @@
-                                echo ( !empty( $options[ $integration ]['approved_check'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['approved_check'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:547` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -547 +547 @@
+                            // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<select name="gb_sf4wp_options[' . $integration . '][position]" class="widefat">';
```

### 🟠 XSS — `wp-sendfox-admin.php:608` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -608 +608 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][enabled]"
```

### 🟠 XSS — `wp-sendfox-admin.php:611` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -611 +611 @@
-                                echo ( !empty( $options[ $integration ]['enabled'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['enabled'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:615` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -615 +615 @@
+                            // FIX: esc_html( $all_integrations[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
                             <p class="hint"><?php echo sprintf( __( 'Enable the %s integration? All new enrollees to any course will be subscribed to your list.', 'sf4wp' ), $all_integrations[ $integration ]['title'] ); ?></p>
```

### 🟠 XSS — `wp-sendfox-admin.php:637` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -637 +637 @@
+                                    // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                     echo '<select name="gb_sf4wp_options[' . $integration . '][list]" class="widefat">';
```

### 🟠 XSS — `wp-sendfox-admin.php:669` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -669 +669 @@
+                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="gb_sf4wp_options[<?php echo $integration; ?>][dummy]" value="1" />
```

### 🟠 XSS — `wp-sendfox-admin.php:695` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -695 +695 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][enabled]"
```

### 🟠 XSS — `wp-sendfox-admin.php:698` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -698 +698 @@
-                                echo ( !empty( $options[ $integration ]['enabled'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['enabled'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:702` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -702 +702 @@
+                            // FIX: esc_html( $all_integrations[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
                             <p class="hint"><?php echo sprintf( __( 'Enable the %s integration? This will add SendFox to the list of email providers in Divi.', 'sf4wp' ), $all_integrations[ $integration ]['title'] ); ?></p>
```

### 🟠 XSS — `wp-sendfox-admin.php:710` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -710 +710 @@
+                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="gb_sf4wp_options[<?php echo $integration; ?>][dummy]" value="1" />
```

### 🟠 XSS — `wp-sendfox-admin.php:732` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -732 +732 @@
+                                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                                 name="gb_sf4wp_options[<?php echo $integration; ?>][enabled]"
```

### 🟠 XSS — `wp-sendfox-admin.php:735` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -735 +735 @@
-                                echo ( !empty( $options[ $integration ]['enabled'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['enabled'] ) ?
```

### 🟠 XSS — `wp-sendfox-admin.php:738` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -738 +738 @@
+                            // FIX: esc_html( $all_integrations[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
                             <p class="hint"><?php echo sprintf( __( 'Enable the %s integration? This will add new Email Optin block to Gutenberg blocks.', 'sf4wp' ), $all_integrations[ $integration ]['title'] ); ?></p>
```

### 🟠 XSS — `wp-sendfox-admin.php:743` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -743 +743 @@
+                // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="gb_sf4wp_options[<?php echo $integration; ?>][dummy]" value="1" />
```

### 🟡 XSS — `wp-sendfox-admin.php:312` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -312 +312 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' .
```

### ⚪ XSS — `wp-sendfox-admin.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -119 +119 @@
+            // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="?page=' . GB_SF4WP_ID . '&tab=' . $k . '" class="nav-tab' . ( ( $_GET[ 'tab' ] == $k ) ? ' nav-tab-active' : '' ) . '">' . $m . '</a>';
```

### ⚪ XSS — `wp-sendfox-admin.php:296` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -296 +296 @@
+            // FIX: esc_html( $integration )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo ( ( !empty( $integration ) && $integration !== 'list' ) ? '<a class="linkback" href="' . admin_url( 'admin.php?page=' . GB_SF4WP_ID . '&tab=integrations' ) . '">' . __( 'back to all integrations', 'sf4wp' ) . '</a>' : '' ); ?>
```

### ⚪ XSS — `wp-sendfox-admin.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -490 +490 @@
-                                echo ( !empty( $options[ $integration ]['label'] ) ? 
+                                // FIX: esc_html( $options[ $integration ] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo ( !empty( $options[ $integration ]['label'] ) ?
```

### 🔶 FILE_UPLOAD — `wp-sendfox-admin.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:wp-sendfox-admin.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `wp-sendfox-admin.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -221 +221 @@
+                            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="admin.php?page=<?php echo esc_attr( $_GET['page'] ); ?>&action=reload_lists" class="button button-secondary"><?php _e( 'Reload lists', 'sf4wp' ); ?></a>
```

### ⚫ XSS — `wp-sendfox-admin.php:1099` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -1099 +1099 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script type="text/javascript">document.location.replace("admin.php?page=' . esc_attr( $_GET['page'] ) . '&tab=log");</script>';
```

### ⚫ XSS — `wp-sendfox-admin.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-sendfox-admin.php
+++ b/wp-sendfox-admin.php
@@ -1119 +1119 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div><br /><a href="admin.php?page=' . esc_attr( $_GET['page'] ) . '&tab=log&clear-log=1" class="button button-secondary">' . __( 'Clear log', 'sf4wp' ) . '</a></div>';
```

---

```
======================================
Round Summary

Target:          wp-sendfox
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      32  FalsePositives(x-verified): 3
Root Cause:      name="gb_sf4wp_options[<?php echo $integration; ?>][enabled]"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
