# Vulnerability Scan Report — `restrict-content` v4.0.1

- Generated: 2026-07-22 07:14:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a356539297aa44e68dc90bfb25e02fab5b34c41d58b44ddb2776eca74827545`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 29 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 34 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/includes/admin/add-ons.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/add-ons.php
+++ b/core/includes/admin/add-ons.php
@@ -62 +62 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo rcp_add_ons_get_feed( $active_tab ); ?>
```

### 🟠 HEADER_INJECTION — `core/includes/login-functions.php:155` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/core/includes/login-functions.php
+++ b/core/includes/login-functions.php
@@ -155 +155 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 XSS — `core/includes/template-functions.php:305` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/includes/template-functions.php
+++ b/core/includes/template-functions.php
@@ -305 +305 @@
+// FIX: esc_html( $emails )   /* or esc_attr / wp_kses_post depending on context */
 echo $emails->generate_preview( $message );
```

### 🟠 XSS — `legacy/includes/forms.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -45 +45 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo rc_change_password_form( $args );
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -49 +49 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo get_avatar( $user->user_email, 150 ); ?>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -64 +64 @@
+// FIX: esc_html( $customer )   /* or esc_attr / wp_kses_post depending on context */
 <?php printf( __( '%s Lifetime Value', 'rcp' ), rcp_currency_filter( $customer->get_lifetime_value() ) ); ?>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -77 +77 @@
+// FIX: esc_html( $customer )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $customer->get_id(); ?>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -104 +104 @@
+// FIX: esc_html( $customer )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $customer->get_date_registered(); ?>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:124` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -124 +124 @@
+// FIX: esc_html( $last_login )   /* or esc_attr / wp_kses_post depending on context */
 echo $last_login;
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -203 +203 @@
+// FIX: esc_html( $terms_agreed_date )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>' . date_i18n( get_option( 'date_format' ) . ' H:i:s', $terms_agreed_date ) . '</li>';
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:218` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -218 +218 @@
+// FIX: esc_html( $privacy_policy_agreed_date )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>' . date_i18n( get_option( 'date_format' ) . ' H:i:s', $privacy_policy_agreed_date ) . '</li>';
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -249 +249 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $membership->get_membership_level_name(); ?>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:254` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -254 +254 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <td data-colname="<?php esc_attr_e( 'Amount', 'rcp' ); ?>"><?php echo $membership->get_formatted_billing_cycle(); ?></td>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:309` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -309 +309 @@
+// FIX: esc_html( $payment )   /* or esc_attr / wp_kses_post depending on context */
 <td data-colname="<?php esc_attr_e( 'Date', 'rcp' ); ?>"><?php echo $payment->date; ?></td>
```

### 🟡 XSS — `core/includes/admin/customers/edit-customer.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -337 +337 @@
+// FIX: esc_html( $customer )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wpautop( $customer->get_notes() ); ?>
```

### 🟡 LFI — `core/includes/admin/export/export-actions.php:275` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/export/export-actions.php
+++ b/core/includes/admin/export/export-actions.php
@@ -275 +275 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path );
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -74 +74 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $membership->get_id(); ?>
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -94 +94 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <span class="rcp-current-membership-level"><?php echo $membership->get_membership_level_name(); ?></span>
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -114 +114 @@
+// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . esc_attr( $status ) . '"' . selected( $status, $membership->get_status(), false ) . '>' . rcp_get_status_label( $status ) . '</option>';
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -147 +147 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( _n( 'every %2$s', '%d %s', $membership_level->duration, 'rcp' ), $membership_level->duration, $duration_unit );
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -151 +151 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 echo $membership->get_formatted_billing_cycle();
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -163 +163 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( '%d / Until Cancelled', 'rcp' ), $membership->get_times_billed() );
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:167` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -167 +167 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( '%d / %d', 'rcp' ), $membership->get_times_billed(), $renewals );
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:180` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -180 +180 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <span class="rcp-membership-created"><?php echo $membership->get_created_date(); ?></span>
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:193` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -193 +193 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <span class="rcp-membership-expiration"><?php echo ( 'none' == $membership->get_expiration_date() ) ? __( 'Never Expires', 'rcp' ) : $membership->get_expiration_date(); ?></span>
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:215` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -215 +215 @@
+// FIX: esc_html( $cancellation_date )   /* or esc_attr / wp_kses_post depending on context */
 echo $cancellation_date;
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:310` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -310 +310 @@
+// FIX: esc_html( $previous_membership )   /* or esc_attr / wp_kses_post depending on context */
 echo $previous_membership->get_membership_level_name();
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:351` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -351 +351 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( 'The customer will be automatically billed %s on: %s.', 'rcp' ), $membership->get_recurring_amount( true ), $membership->get_expiration_date( true ) );
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:404` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -404 +404 @@
+// FIX: esc_html( $payment )   /* or esc_attr / wp_kses_post depending on context */
 <td data-colname="<?php esc_attr_e( 'Date', 'rcp' ); ?>"><?php echo $payment->date; ?></td>
```

### 🟡 XSS — `core/includes/admin/memberships/edit-membership.php:474` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -474 +474 @@
+// FIX: esc_html( $membership )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wpautop( $membership->get_notes() ); ?>
```

### 🟡 XSS — `core/includes/admin/tools/tools-page.php:386` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -386 +386 @@
+// FIX: esc_html( $importer['key'] )   /* or esc_attr / wp_kses_post depending on context */
 <label for="rcp-<?php echo sanitize_html_class( $importer['key'] ); ?>-import-file"><?php _e( 'CSV File', 'rcp' ); ?></label>
```

### 🟡 XSS — `core/includes/admin/tools/tools-page.php:390` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -390 +390 @@
+// FIX: esc_html( $importer['key'] )   /* or esc_attr / wp_kses_post depending on context */
 <input id="rcp-<?php echo sanitize_html_class( $importer['key'] ); ?>-import-file" name="import_file" type="file"/>
```

### 🟡 XSS — `core/includes/admin/tools/tools-page.php:419` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -419 +419 @@
+// FIX: esc_html( $importer['key'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="rcp-import-<?php echo sanitize_html_class( $importer['key'] ); ?>-options" class="rcp-import-options" style="display:none;">
```

### 🔵 XSS — `core/includes/admin/class-rcp-add-on-updater.php:293` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/class-rcp-add-on-updater.php
+++ b/core/includes/admin/class-rcp-add-on-updater.php
@@ -293 +293 @@
+			// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="background:#fff;padding:10px;height:100%;">' . $response->sections['changelog'] . '</div>';
```

### 🔵 XSS — `core/includes/admin/tools/tools-page.php:139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -139 +139 @@
+	// FIX: esc_html( $_POST['rcp-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_strip_all_tags( $_POST['rcp-sysinfo'] );
```

### 🔵 XSS — `core/includes/admin/tools/tools-page.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -204 +204 @@
+		// FIX: esc_html( $_REQUEST['rcp-debug-log-contents'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_strip_all_tags( $_REQUEST['rcp-debug-log-contents'] );
```

### ⚪ LFI — `core/includes/admin/export/export-actions.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/export/export-actions.php
+++ b/core/includes/admin/export/export-actions.php
@@ -113 +113 @@
+		// FIX: use an allowlist; validate_file($exporter['callback_file']) and restrict to a known base dir
 		require_once $exporter['callback_file'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `restrictcontent.php:937` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rcp_add_to_stripe_mailing_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax restrict_content_submit_data_to_stripe_mailing_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/includes/forms.php:619` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rc_process_registration_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rc_process_registration_form() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rcp-register-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/includes/forms.php:618` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rc_process_registration_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax rc_process_registration_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/ajax-actions.php:255` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rcp_braintree_3ds_validation_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax entry 'rcp_braintree_3ds_validation_fields' -> rcp_braintree_3ds_validation_fields() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/includes/gateways/class-rcp-payment-gateway-stripe.php:895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/includes/gateways/class-rcp-payment-gateway-stripe.php
+++ b/core/includes/gateways/class-rcp-payment-gateway-stripe.php
@@ -895 +895 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body       = @file_get_contents( 'php://input' );
```

### ⚫ SSRF — `core/includes/admin/admin-pages.php:787` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/admin-pages.php
+++ b/core/includes/admin/admin-pages.php
@@ -787 +787 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( 'https://api.ithemes.com/email/send', $fields );
```

### ⚫ XSS — `core/includes/admin/customers/edit-customer.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -304 +304 @@
+// FIX: esc_html( $payment )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo esc_url( add_query_arg( 'payment_id', urlencode( $payment->id ), admin_url( 'admin.php?page=rcp-payments&view=edit-payment' ) ) ); ?>"><?php echo $payment->id; ?></a>
```

### ⚫ XSS — `core/includes/admin/customers/edit-customer.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/customers/edit-customer.php
+++ b/core/includes/admin/customers/edit-customer.php
@@ -321 +321 @@
+// FIX: esc_html( $customer )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo esc_url( add_query_arg( 'user_id', urlencode( $customer->get_user_id() ), admin_url( 'admin.php?page=rcp-payments' ) ) ); ?>"><?php printf( __( 'View all %d payments', 'rcp' ), number_format_i18n( $number_payments ) ); ?></a>
```

### ⚫ XSS — `core/includes/admin/memberships/edit-membership.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/edit-membership.php
+++ b/core/includes/admin/memberships/edit-membership.php
@@ -399 +399 @@
+// FIX: esc_html( $payment )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo esc_url( add_query_arg( 'payment_id', urlencode( $payment->id ), admin_url( 'admin.php?page=rcp-payments&view=edit-payment' ) ) ); ?>"><?php echo $payment->id; ?></a>
```

### ⚫ XSS — `core/includes/admin/tools/tools-page.php:438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -438 +438 @@
+// FIX: esc_html( $column_key )   /* or esc_attr / wp_kses_post depending on context */
 <select name="rcp_import_field[<?php echo sanitize_html_class( $column_key ); ?>]" class="rcp-import-csv-column" data-field="<?php echo esc_attr( $column_value ); ?>">
```

### ⚫ SSRF — `legacy/includes/settings.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/settings.php
+++ b/legacy/includes/settings.php
@@ -615 +615 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( 'https://api.ithemes.com/email/send', $fields );
```

### ⚫ SSRF — `restrictcontent.php:925` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/restrictcontent.php
+++ b/restrictcontent.php
@@ -925 +925 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://api-dev.ithemes.com/newsletter/subscribe', $fields);
```

### ⚫ FILE_UPLOAD — `core/includes/admin/import/import-actions.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/import/import-actions.php
+++ b/core/includes/admin/import/import-actions.php
@@ -97 +97 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$import_file = wp_handle_upload( $_FILES['import_file'], array( 'test_form' => false ) );
```

### ⚫ XSS — `core/includes/admin/admin-notices.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/admin-notices.php
+++ b/core/includes/admin/admin-notices.php
@@ -302 +302 @@
+					// FIX: esc_html( $_GET['rcp_auto_renew_toggle_error'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo esc_html( urldecode( $_GET['rcp_auto_renew_toggle_error'] ) ); ?>
```

### ⚫ XSS — `core/includes/admin/members/edit-member.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/members/edit-member.php
+++ b/core/includes/admin/members/edit-member.php
@@ -263 +263 @@
+		// FIX: esc_html( $_GET['edit_member'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="user" value="<?php echo absint( urldecode( $_GET['edit_member'] ) ); ?>"/>
```

### ⚫ XSS — `core/includes/admin/memberships/add-membership.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/memberships/add-membership.php
+++ b/core/includes/admin/memberships/add-membership.php
@@ -46 +46 @@
+									// FIX: esc_html( $_GET['email'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" id="rcp-customer-email" class="rcp-user-search" data-return-field="user_email" name="user_email" placeholder="<?php esc_attr_e( 'Email', 'rcp' ); ?>" value="<?php echo ! empty( $_GET['email'] ) ? esc_attr( rawurldecode( $_GET['email'] ) ) : ''; ?>"/>
```

### ⚫ XSS — `core/includes/admin/reminders/subscription-reminder-view.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/reminders/subscription-reminder-view.php
+++ b/core/includes/admin/reminders/subscription-reminder-view.php
@@ -136 +136 @@
+			// FIX: esc_html( $new_notice )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="notice-id" value="<?php echo ! $new_notice ? esc_attr( $notice_id ) : ''; ?>"/>
```

### ⚫ XSS — `core/includes/admin/reminders/subscription-reminder-view.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/reminders/subscription-reminder-view.php
+++ b/core/includes/admin/reminders/subscription-reminder-view.php
@@ -138 +138 @@
+			// FIX: esc_html( $new_notice )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="submit" value="<?php echo ! $new_notice ? esc_attr__( 'Edit Reminder Notice', 'rcp' ) : esc_attr__( 'Add Reminder Notice', 'rcp' ); ?>" class="button-primary"/>
```

### ⚫ XSS — `core/includes/admin/subscriptions/edit-subscription.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/subscriptions/edit-subscription.php
+++ b/core/includes/admin/subscriptions/edit-subscription.php
@@ -169 +169 @@
+		// FIX: esc_html( $_GET['edit_subscription'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="subscription_id" value="<?php echo absint( urldecode( $_GET['edit_subscription'] ) ); ?>"/>
```

### ⚫ XSS — `core/includes/admin/tools/tools-page.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -339 +339 @@
+				// FIX: esc_html( $importer_key )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url( add_query_arg( 'rcp-csv-importer', urlencode( $importer_key ), admin_url( 'admin.php?page=rcp-tools&tab=import' ) ) ); ?>"<?php echo ( $importer_key === $current ) ? ' class="current"' : ''; ?>><?php echo esc_html( $importer_details['name'] ); ?></a>
```

### ⚫ XSS — `core/includes/admin/tools/tools-page.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/admin/tools/tools-page.php
+++ b/core/includes/admin/tools/tools-page.php
@@ -497 +497 @@
+				// FIX: esc_html( $exporter_key )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url( add_query_arg( 'rcp-csv-exporter', urlencode( $exporter_key ), admin_url( 'admin.php?page=rcp-tools&tab=export' ) ) ); ?>"<?php echo ( $exporter_key === $current ) ? ' class="current"' : ''; ?>><?php echo esc_html( $exporter_details['name'] ); ?></a>
```

### ⚫ XSS — `core/templates/login.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/login.php
+++ b/core/templates/login.php
@@ -49 +49 @@
+					// FIX: esc_html( $_GET['rcp_redirect'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="rcp_redirect" value="<?php echo esc_url( $_GET['rcp_redirect'] ); ?>"/>
```

### ⚫ XSS — `core/templates/paypal-express-confirm.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/paypal-express-confirm.php
+++ b/core/templates/paypal-express-confirm.php
@@ -87 +87 @@
+	// FIX: esc_html( $_GET['token'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="token" value="<?php echo esc_attr( $_GET['token'] ); ?>" />
```

### ⚫ XSS — `core/templates/paypal-express-confirm.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/paypal-express-confirm.php
+++ b/core/templates/paypal-express-confirm.php
@@ -88 +88 @@
+	// FIX: esc_html( $_GET['PayerID'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="payer_id" value="<?php echo esc_attr( $_GET['PayerID'] ); ?>" />
```

### ⚫ XSS — `core/templates/register-common.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -56 +56 @@
+				// FIX: esc_html( $_POST['rcp_user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="rcp_user_login" id="rcp_user_login" class="required" type="text" <?php if( isset( $_POST['rcp_user_login'] ) ) { echo 'value="' . esc_attr( $_POST['rcp_user_login'] ) . '"'; } ?>/>
```

### ⚫ XSS — `core/templates/register-common.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -60 +60 @@
+				// FIX: esc_html( $_POST['rcp_user_email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="rcp_user_email" id="rcp_user_email" class="required" type="text" <?php if( isset( $_POST['rcp_user_email'] ) ) { echo 'value="' . esc_attr( $_POST['rcp_user_email'] ) . '"'; } ?>/>
```

### ⚫ XSS — `core/templates/register-common.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -64 +64 @@
+				// FIX: esc_html( $_POST['rcp_user_first'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="rcp_user_first" id="rcp_user_first" type="text" <?php if( isset( $_POST['rcp_user_first'] ) ) { echo 'value="' . esc_attr( $_POST['rcp_user_first'] ) . '"'; } ?>/>
```

### ⚫ XSS — `core/templates/register-common.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -68 +68 @@
+				// FIX: esc_html( $_POST['rcp_user_last'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="rcp_user_last" id="rcp_user_last" type="text" <?php if( isset( $_POST['rcp_user_last'] ) ) { echo 'value="' . esc_attr( $_POST['rcp_user_last'] ) . '"'; } ?>/>
```

### ⚫ XSS — `core/templates/register-common.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -100 +100 @@
+						// FIX: esc_html( $each_level )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" id="rcp_subscription_level_<?php echo esc_attr( $each_level->get_id() ); ?>" class="required rcp_level" <?php if ( $i == 0 || ( isset( $_GET['level'] ) && $_GET['level'] == $each_level->get_id() ) ) { echo 'checked="checked"'; } ?> name="rcp_level" rel="<?php echo esc_attr( $each_level->get_price() ); ?>" value="<?php echo esc_attr( $each_level->get_id() ); ?>" <?php if( $each_level->is_lifetime() ) { echo 'data-duration="forever"'; } if ( $each_level->has_trial() ) { echo 'data-has-trial="true"'; } ?>/>
```

### ⚫ XSS — `core/templates/register-common.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -203 +203 @@
+								// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="rcp_gateway_<?php echo esc_attr( $key );?>" name="rcp_gateway" type="radio" class="rcp_gateway_option_input" value="<?php echo esc_attr( $key ); ?>" data-supports-recurring="<?php echo esc_attr( $recurring ); ?>" data-supports-trial="<?php echo esc_attr( $trial ); ?>" <?php checked( $i, 1 ); ?>>
```

### ⚫ XSS — `core/templates/register-common.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/register-common.php
+++ b/core/templates/register-common.php
@@ -283 +283 @@
+		// FIX: esc_html( $_GET[ 'rcp_redirect' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="rcp_redirect" value="<?php echo esc_url( $_GET[ 'rcp_redirect' ] ) ?>"/>
```

### ⚫ XSS — `core/templates/subscription.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/subscription.php
+++ b/core/templates/subscription.php
@@ -35 +35 @@
+	// FIX: esc_html( $_GET['cancellation_failure'] )   /* or esc_attr / wp_kses_post depending on context */
 	<p class="rcp_error"><span><?php echo esc_html( urldecode( $_GET['cancellation_failure'] ) ); ?> </span></p>
```

### ⚫ XSS — `legacy/includes/forms.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -399 +399 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="rc_password_reset_key" value="<?php echo esc_attr( $key ); ?>"/>
```

### ⚫ XSS — `legacy/includes/forms.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -400 +400 @@
+				// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="rc_password_reset_login" value="<?php echo esc_attr( $login ); ?>"/>
```

### ⚫ XSS — `legacy/includes/forms.php:512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -512 +512 @@
+					// FIX: esc_html( $_POST['rc_user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="rc_user_login" id="rc_user_login" class="required" type="text" <?php if( isset( $_POST['rc_user_login'] ) ) { echo 'value="' . esc_attr( $_POST['rc_user_login'] ) . '"'; } ?> required/>
```

### ⚫ XSS — `legacy/includes/forms.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -516 +516 @@
+					// FIX: esc_html( $_POST['rc_user_email'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="rc_user_email" id="rc_user_email" class="required" type="text" <?php if( isset( $_POST['rc_user_email'] ) ) { echo 'value="' . esc_attr( $_POST['rc_user_email'] ) . '"'; } ?> required/>
```

### ⚫ XSS — `legacy/includes/forms.php:520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -520 +520 @@
+					// FIX: esc_html( $_POST['rc_user_first'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="rc_user_first" id="rc_user_first" type="text" <?php if( isset( $_POST['rc_user_first'] ) ) { echo 'value="' . esc_attr( $_POST['rc_user_first'] ) . '"'; } ?>/>
```

### ⚫ XSS — `legacy/includes/forms.php:524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/forms.php
+++ b/legacy/includes/forms.php
@@ -524 +524 @@
+					// FIX: esc_html( $_POST['rc_user_last'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="rc_user_last" id="rc_user_last" type="text" <?php if( isset( $_POST['rc_user_last'] ) ) { echo 'value="' . esc_attr( $_POST['rc_user_last'] ) . '"'; } ?>/>
```

---

```
======================================
Round Summary

Target:          restrict-content
Version:         4.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      41  FalsePositives(x-verified): 34
Root Cause:      <?php echo rcp_add_ons_get_feed( $active_tab ); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
