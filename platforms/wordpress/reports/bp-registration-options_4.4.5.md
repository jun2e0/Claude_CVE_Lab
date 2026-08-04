# Vulnerability Scan Report — `bp-registration-options` v4.4.5

- Generated: 2026-08-04 00:09:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f75a14c9a00008a8af68b42fa12a2af63dfcd485cbdb6e4024d9fbc4451a73e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/admin.php:725` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -725 +725 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $user->avatar_mini; ?>
```

### 🟡 XSS — `includes/admin.php:734` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -734 +734 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo $user->fullname;
```

### 🟡 XSS — `includes/admin.php:741` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -741 +741 @@
+// FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
 echo $user_data->user_login;
```

### 🟡 XSS — `includes/admin.php:745` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -745 +745 @@
+// FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
 <a href="mailto:<?php echo $user_data->data->user_email;?>">
```

### 🟡 XSS — `includes/admin.php:750` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -750 +750 @@
+// FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $user_data->data->user_registered; ?>
```

### ⚪ XSS — `includes/admin.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -462 +462 @@
+	// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 	<?php // <a class="nav-tab<?php if ( $page == 'banned' ) echo ' nav-tab-active';?" <?php //href="<?php echo admin_url( 'admin.php?page=bp_registration_options_banned' ); ?"><?php //_e( 'Banned', 'bp-registration-options' ); </a>?>
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -460 +460 @@
+	// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab<?php if ( ! $page ) { echo ' nav-tab-active'; } ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=bp_registration_options' ) ); ?>"><?php esc_html_e( 'General Settings', 'bp-registration-options' ); ?></a>
```

### ⚫ XSS — `includes/admin.php:461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -461 +461 @@
+	// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab<?php if ( 'requests' === $page ) { echo ' nav-tab-active'; } ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=bp_registration_options_member_requests' ) ); ?>"><?php _e( 'Member Requests', 'bp-registration-options' ); ?> (<?php echo $member_requests;?>)</a>
```

### ⚫ XSS — `includes/admin.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -463 +463 @@
+	// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 	<?php // <a class="nav-tab<?php if ( 'help' === $page ) { echo ' nav-tab-active'; } ?><?php //" href="<?php echo esc_attr( admin_url( 'admin.php?page=bp_registration_options_help_support' ) ); "><?php esc_html_e( 'Help / Support', 'bp-registration-options' ); //</a> ?>
```

---

```
======================================
Round Summary

Target:          bp-registration-options
Version:         4.4.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      <?php echo $user->avatar_mini; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
