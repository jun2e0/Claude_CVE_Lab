# Vulnerability Scan Report — `course-booking-system` v7.0.8

- Generated: 2026-09-18 07:48:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d17a830fe22cbbbe9ce508934f0c08893022924f83a6b7b198cc0da0bfadc549`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/ajax.php:492` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -492 +492 @@
+// FIX: json_decode($notifications) OR unserialize($notifications, ['allowed_classes' => false])
 $notifications = maybe_unserialize( get_user_meta( $waitlist->user_id, 'notifications', true ) );
```

### 🔵 LFI — `includes/admin/settings.php:1457` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings.php
+++ b/includes/admin/settings.php
@@ -1457 +1457 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle = fopen( $_FILES['course_booking_system_import']['tmp_name'], 'r' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:906` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cbs_action_week`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler cbs_action_week() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/ajax/single-course.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/single-course.php
+++ b/includes/ajax/single-course.php
@@ -225 +225 @@
+// FIX: json_decode($notifications) OR unserialize($notifications, ['allowed_classes' => false])
 $notifications = maybe_unserialize( get_user_meta( $abo->user_id, 'notifications', true ) );
```

### ⚫ DESERIALIZE — `includes/ajax/single-course.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/single-course.php
+++ b/includes/ajax/single-course.php
@@ -257 +257 @@
+// FIX: json_decode($notifications) OR unserialize($notifications, ['allowed_classes' => false])
 $notifications = maybe_unserialize( get_user_meta( $booking->user_id, 'notifications', true ) );
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -37 +37 @@
+		// FIX: esc_html( $_POST['billing_first_name'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="input-text" name="billing_first_name" id="billing_first_name" value="<?php echo !empty( $_POST['billing_first_name'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_first_name'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -41 +41 @@
+		// FIX: esc_html( $_POST['billing_last_name'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="input-text" name="billing_last_name" id="billing_last_name" value="<?php echo !empty( $_POST['billing_last_name'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_last_name'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -47 +47 @@
+		// FIX: esc_html( $_POST['billing_address_1'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="input-text" name="billing_address_1" id="billing_address_1" value="<?php echo !empty( $_POST['billing_address_1'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_address_1'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -51 +51 @@
+		// FIX: esc_html( $_POST['billing_postcode'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="tel" class="input-text" name="billing_postcode" id="billing_postcode" value="<?php echo !empty( $_POST['billing_postcode'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_postcode'] ) ) ): ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -55 +55 @@
+		// FIX: esc_html( $_POST['billing_city'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="input-text" name="billing_city" id="billing_city" value="<?php echo !empty( $_POST['billing_city'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_city'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -61 +61 @@
+			// FIX: esc_html( $_POST['billing_phone'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="tel" class="input-text" name="billing_phone" id="billing_phone" value="<?php echo !empty( $_POST['billing_phone'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['billing_phone'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -66 +66 @@
+			// FIX: esc_html( $_POST['birthday'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="date" class="input-text" name="birthday" id="birthday" value="<?php echo !empty( $_POST['birthday'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['birthday'] ) ) ) : ''; ?>" placeholder="YYYY-MM-DD" />
```

### ⚫ XSS — `includes/woocommerce/woocommerce.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -75 +75 @@
+			// FIX: esc_html( $_POST['referral'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="email" class="input-text" name="referral" id="referral" value="<?php echo !empty( $_POST['referral'] ) ? esc_attr( sanitize_email( wp_unslash( $_POST['referral'] ) ) ) : ''; ?>" />
```

### ⚫ HEADER_INJECTION — `includes/woocommerce/woocommerce.php:699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce/woocommerce.php
+++ b/includes/woocommerce/woocommerce.php
@@ -699 +699 @@
+		// FIX: strip CR/LF and sanitize before header( $_GET['last-course-visited'] )
 		setcookie( 'last-course-visited', urldecode( sanitize_url( wp_unslash( $_GET['last-course-visited'] ) ) ), current_time( 'timestamp' ) + HOUR_IN_SECONDS, '/' );
```

---

```
======================================
Round Summary

Target:          course-booking-system
Version:         7.0.8
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 11
Root Cause:      $notifications = maybe_unserialize( get_user_meta( $waitlist->user_id, 'notifica
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
