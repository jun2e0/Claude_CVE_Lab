# Vulnerability Scan Report — `lastudio-element-kit` v1.6.2

- Generated: 2026-07-17 04:53:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48e27e008eeaa5beff5349147fb13a4159a14844d7d049ef611f49881e5618ab`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/modules/screenshots/module.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/modules/screenshots/module.php
+++ b/includes/modules/screenshots/module.php
@@ -237 +237 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->get_proxy_data( $_GET['href'] ); // phpcs:ignore -- Nonce was checked on the above method
```

### 🟠 XSS — `includes/modules/woofilters/module.php:637` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/modules/woofilters/module.php
+++ b/includes/modules/woofilters/module.php
@@ -637 +637 @@
+                // FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li><a rel="nofollow" aria-label="' . esc_attr__( 'Remove filter', 'woocommerce' ) . '" href="' . esc_url( $link ) . '"><span>' . sprintf( esc_html__( 'Min %s', 'woocommerce' ), wc_price( $min_price ) ) . '</span><i class="lastudioicon-e-remove"></i></a></li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟠 XSS — `includes/modules/woofilters/module.php:643` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/modules/woofilters/module.php
+++ b/includes/modules/woofilters/module.php
@@ -643 +643 @@
+                // FIX: esc_html( $link )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li><a rel="nofollow" aria-label="' . esc_attr__( 'Remove filter', 'woocommerce' ) . '" href="' . esc_url( $link ) . '"><span>' . sprintf( esc_html__( 'Max %s', 'woocommerce' ), wc_price( $max_price ) ) . '</span><i class="lastudioicon-e-remove"></i></a></li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `includes/addons/login.php:829` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/addons/login.php
+++ b/includes/addons/login.php
@@ -829 +829 @@
+// FIX: esc_html( $login_form )   /* or esc_attr / wp_kses_post depending on context */
 echo $login_form; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `includes/modules/woofilters/module.php:881` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/woofilters/module.php
+++ b/includes/modules/woofilters/module.php
@@ -881 +881 @@
+// FIX: esc_html( $term_html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'woocommerce_layered_nav_term_html', $term_html, $term, $link, $count );
```

### 🟡 XSS — `includes/modules/woofilters/module.php:974` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/woofilters/module.php
+++ b/includes/modules/woofilters/module.php
@@ -974 +974 @@
+// FIX: esc_html( $term_html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'woocommerce_layered_nav_term_html', $term_html, $term, $link, $count );
```

### 🟡 XSS — `includes/modules/woofilters/module.php:1136` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/woofilters/module.php
+++ b/includes/modules/woofilters/module.php
@@ -1136 +1136 @@
+// FIX: esc_html( $term_html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'woocommerce_layered_nav_brand_html', $term_html, $term, $link, $count );
```

### 🔵 OPEN_REDIRECT — `includes/class-integration.php:783` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-integration.php
+++ b/includes/class-integration.php
@@ -783 +783 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
                 wp_redirect( $redirect );
```

### ⚪ OPEN_REDIRECT — `includes/class-integration.php:730` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-integration.php
+++ b/includes/class-integration.php
@@ -730 +730 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
                 wp_redirect( $redirect );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-integration.php:1115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unprotected-ajax:elementor_template`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unprotected-ajax handler ajax_get_elementor_template() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-integration.php:1116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unprotected-ajax:elementor_widget`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unprotected-ajax handler ajax_get_elementor_widget() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/modules/dynamic-tags/tags/request-parameter.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/dynamic-tags/tags/request-parameter.php
+++ b/includes/modules/dynamic-tags/tags/request-parameter.php
@@ -59 +59 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		echo htmlentities( wp_kses_post( $value ) );  // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          lastudio-element-kit
Version:         1.6.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      echo $this->get_proxy_data( $_GET['href'] ); // phpcs:ignore -- Nonce was checke
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
