# Vulnerability Scan Report — `scripts-n-styles` v3.5.8

- Generated: 2026-08-11 07:50:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57ec41a18dd1194ac9b3f8e9e1ccf2d6f1673025b5d6b8b3d1a703622b755cbc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔶 axis_review | 8 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 17 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-sns-admin.php:96` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-admin.php
+++ b/includes/class-sns-admin.php
@@ -96 +96 @@
+			// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab<?php echo ( self::MENU_SLUG == $page )               ? ' nav-tab-active': ''; ?>" href="<?php menu_page_url( self::MENU_SLUG );               ?>"><?php _e( 'Global',   'scripts-n-styles' ); ?></a>
```

### 🟠 XSS — `includes/class-sns-admin.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-admin.php
+++ b/includes/class-sns-admin.php
@@ -97 +97 @@
+			// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab<?php echo ( self::MENU_SLUG . '_hoops' == $page )    ? ' nav-tab-active': ''; ?>" href="<?php menu_page_url( self::MENU_SLUG . '_hoops' );    ?>"><?php _e( 'Hoops',   'scripts-n-styles' ); ?></a>
```

### 🟠 XSS — `includes/class-sns-admin.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-admin.php
+++ b/includes/class-sns-admin.php
@@ -99 +99 @@
+			// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab<?php echo ( self::MENU_SLUG . '_theme' == $page )    ? ' nav-tab-active': ''; ?>" href="<?php menu_page_url( self::MENU_SLUG . '_theme' );    ?>"><?php _e( 'Theme',    'scripts-n-styles' ); ?></a>
```

### 🟠 XSS — `includes/class-sns-admin.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-admin.php
+++ b/includes/class-sns-admin.php
@@ -101 +101 @@
+			// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab<?php echo ( self::MENU_SLUG . '_settings' == $page ) ? ' nav-tab-active': ''; ?>" href="<?php menu_page_url( self::MENU_SLUG . '_settings' ); ?>"><?php _e( 'Settings', 'scripts-n-styles' ); ?></a>
```

### 🟠 XSS — `includes/class-sns-admin.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-admin.php
+++ b/includes/class-sns-admin.php
@@ -102 +102 @@
+			// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab<?php echo ( self::MENU_SLUG . '_usage' == $page )    ? ' nav-tab-active': ''; ?>" href="<?php menu_page_url( self::MENU_SLUG . '_usage' );    ?>"><?php _e( 'Usage',    'scripts-n-styles' ); ?></a>
```

### 🟠 XSS — `includes/class-sns-ajax.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -123 +123 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🟢 XSS — `includes/class-sns-ajax.php:135` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -135 +135 @@
+// FIX: esc_html( $styles[ 'styles' ] )   /* or esc_attr / wp_kses_post depending on context */
 if ( ! empty( $styles[ 'styles' ] ) ) echo $styles[ 'styles' ];
```

### 🟢 OPTIONS_WRITE — `includes/class-sns-form.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-form.php
+++ b/includes/class-sns-form.php
@@ -139 +139 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option, $value );
```

### 🟢 XSS — `scripts-n-styles.php:299` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/scripts-n-styles.php
+++ b/scripts-n-styles.php
@@ -299 +299 @@
+// FIX: esc_html( $styles[ 'styles' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $styles[ 'styles' ];
```

### 🟢 XSS — `scripts-n-styles.php:329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/scripts-n-styles.php
+++ b/scripts-n-styles.php
@@ -329 +329 @@
+// FIX: esc_html( $scripts[ 'scripts' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $scripts[ 'scripts' ];
```

### 🟢 XSS — `scripts-n-styles.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/scripts-n-styles.php
+++ b/scripts-n-styles.php
@@ -354 +354 @@
+// FIX: esc_html( $scripts[ 'scripts_in_head' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $scripts[ 'scripts_in_head' ];
```

### 🟢 XSS — `scripts-n-styles.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/scripts-n-styles.php
+++ b/scripts-n-styles.php
@@ -376 +376 @@
+// FIX: esc_html( $html[ 'html_in_head' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $html[ 'html_in_head' ];
```

### 🟢 XSS — `scripts-n-styles.php:397` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/scripts-n-styles.php
+++ b/scripts-n-styles.php
@@ -397 +397 @@
+// FIX: esc_html( $html[ 'html_in_footer' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $html[ 'html_in_footer' ];
```

### 🔵 XSS — `includes/class-sns-ajax.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -97 +97 @@
+		// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $name ) ) exit( 'empty name');
```

### 🔵 XSS — `includes/class-sns-ajax.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -100 +100 @@
+		// FIX: esc_html( $collapsed )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $collapsed ) ) exit( 'empty value');
```

### 🔵 XSS — `includes/class-sns-ajax.php:145` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -145 +145 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -146 +146 @@
+		// FIX: esc_html( $_REQUEST[ 'classes_body' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! isset( $_REQUEST[ 'classes_body' ], $_REQUEST[ 'classes_post' ] ) ) exit( 'Data missing.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -176 +176 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -177 +177 @@
+		// FIX: esc_html( $_REQUEST[ 'scripts' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! isset( $_REQUEST[ 'scripts' ], $_REQUEST[ 'scripts_in_head' ] ) ) exit( 'Data incorrectly sent.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -207 +207 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -208 +208 @@
+		// FIX: esc_html( $_REQUEST[ 'html_in_footer' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! isset( $_REQUEST[ 'html_in_footer' ], $_REQUEST[ 'html_in_head' ] ) ) exit( 'Data incorrectly sent.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -238 +238 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:239` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -239 +239 @@
+		// FIX: esc_html( $_REQUEST[ 'styles' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! isset( $_REQUEST[ 'styles' ] ) ) exit( 'Data incorrectly sent.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:267` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -267 +267 @@
+		// FIX: esc_html( $_REQUEST[ 'format' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'format' ] ) ) exit( 'Missing Format.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -268 +268 @@
+		// FIX: esc_html( $_REQUEST[ 'format' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'format' ][ 'title' ] ) ) exit( 'Title is required.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -269 +269 @@
+		// FIX: esc_html( $_REQUEST[ 'format' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'format' ][ 'classes' ] ) ) exit( 'Classes is required.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -276 +276 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:302` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -302 +302 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:336` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -336 +336 @@
+		// FIX: esc_html( $_REQUEST[ 'post_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'post_id' ] ) ) exit( 'Bad post ID.' );
```

### 🔵 XSS — `includes/class-sns-ajax.php:337` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -337 +337 @@
+		// FIX: esc_html( $_REQUEST[ 'subaction' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( empty( $_REQUEST[ 'subaction' ] ) ) exit( 'missing directive' );
```

### 🔶 XSS — `includes/class-sns-ajax.php:133` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:283` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-AUTH,FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:288` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-AUTH,FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:313` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-AUTH,FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:318` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-AUTH,FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:343` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:367` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `scripts-n-styles.php:388` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=SnS_options)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-sns-form.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-form.php
+++ b/includes/class-sns-form.php
@@ -162 +162 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $value[ 'menu_position' ], home_url() ) )
 wp_redirect( add_query_arg( array( 'message' => 1, 'page' => 'sns_settings' ), admin_url( $value[ 'menu_position' ] ) ) );
```

### ⚫ XSS — `includes/class-sns-ajax.php:427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -427 +427 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		<p>[hoops name="<?php echo esc_attr( $key ) ?>"]</p>
```

### ⚫ XSS — `includes/class-sns-ajax.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -428 +428 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		<textarea style="width: 98%;" cols="40" rows="5" name="SnS_shortcodes[existing][<?php echo esc_attr( $key ) ?>]"
```

### ⚫ XSS — `includes/class-sns-ajax.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-sns-ajax.php
+++ b/includes/class-sns-ajax.php
@@ -429 +429 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			data-sns-shortcode-key="<?php echo esc_attr( $key ) ?>" class="codemirror-new htmlmixed"><?php echo esc_textarea( stripslashes( $value ) ) ?></textarea>
```

---

```
======================================
Round Summary

Target:          scripts-n-styles
Version:         3.5.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      38  FalsePositives(x-verified): 4
Root Cause:      <a class="nav-tab<?php echo ( self::MENU_SLUG == $page )               ? ' nav-t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
