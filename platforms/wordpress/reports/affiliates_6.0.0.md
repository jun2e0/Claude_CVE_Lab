# Vulnerability Scan Report — `affiliates` v6.0.0

- Generated: 2026-07-29 07:22:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0df217cc2233238c11f7de8204170eeb3e54d1ad8ee8a63cf680cd1483a91c0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/core/affiliates-admin-referral-edit.php:281` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-referral-edit.php
+++ b/lib/core/affiliates-admin-referral-edit.php
@@ -281 +281 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 XSS — `lib/core/affiliates-admin-referral-remove.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-referral-remove.php
+++ b/lib/core/affiliates-admin-referral-remove.php
@@ -171 +171 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 DESERIALIZE — `lib/core/class-affiliates-admin-user-profile.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-admin-user-profile.php
+++ b/lib/core/class-affiliates-admin-user-profile.php
@@ -171 +171 @@
+				// FIX: json_decode($user_id) OR unserialize($user_id, ['allowed_classes' => false])
 				update_user_meta( $user_id, $name, maybe_unserialize( $meta_value ) );
```

### 🟠 XSS — `lib/core/class-affiliates-totals.php:557` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-totals.php
+++ b/lib/core/class-affiliates-totals.php
@@ -557 +557 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 OPEN_REDIRECT — `lib/core/wp-init.php:1024` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/lib/core/wp-init.php
+++ b/lib/core/wp-init.php
@@ -1024 +1024 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $current_url, home_url() ) )
 			wp_redirect( $current_url, $status );
```

### 🟡 XSS — `lib/core/affiliates-admin-hits-uri.php:755` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-hits-uri.php
+++ b/lib/core/affiliates-admin-hits-uri.php
@@ -755 +755 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 DESERIALIZE — `lib/core/affiliates-admin-referrals.php:678` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-referrals.php
+++ b/lib/core/affiliates-admin-referrals.php
@@ -678 +678 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( $data );
```

### 🟡 XSS — `lib/core/affiliates-admin-referrals.php:765` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-referrals.php
+++ b/lib/core/affiliates-admin-referrals.php
@@ -765 +765 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 XSS — `lib/core/affiliates-admin.php:302` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin.php
+++ b/lib/core/affiliates-admin.php
@@ -302 +302 @@
+// FIX: esc_html( $days_back )   /* or esc_attr / wp_kses_post depending on context */
 echo '<h2>' . sprintf( esc_html__( '%d Day Charts', 'affiliates' ), $days_back ) . '</h2>';
```

### 🟡 XSS — `lib/core/class-affiliates-admin-notifications.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-admin-notifications.php
+++ b/lib/core/class-affiliates-admin-notifications.php
@@ -75 +75 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo
```

### 🟡 XSS — `lib/core/class-affiliates-settings-general.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-settings-general.php
+++ b/lib/core/class-affiliates-settings-general.php
@@ -132 +132 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="info">' .
```

### 🟢 XSS — `lib/core/affiliates-admin-user-registration.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-user-registration.php
+++ b/lib/core/affiliates-admin-user-registration.php
@@ -215 +215 @@
+// FIX: esc_html( $status_select )   /* or esc_attr / wp_kses_post depending on context */
 echo $status_select;
```

### 🟢 RCE — `lib/core/class-affiliates-user-registration.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-user-registration.php
+++ b/lib/core/class-affiliates-user-registration.php
@@ -69 +69 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 extract( $params );
```

### 🔵 XSS — `lib/core/class-affiliates-contact.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-contact.php
+++ b/lib/core/class-affiliates-contact.php
@@ -183 +183 @@
+			// FIX: esc_html( $ext )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<textarea id="affiliates-contact-form' . $ext . '-message" name="message">' . $message . '</textarea>';
```

### 🔵 XSS — `lib/core/class-affiliates-contact.php:184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-contact.php
+++ b/lib/core/class-affiliates-contact.php
@@ -184 +184 @@
+			// FIX: esc_html( $captcha )   /* or esc_attr / wp_kses_post depending on context */
 			echo Affiliates_Contact::captcha_get( $captcha );
```

### 🔵 XSS — `lib/core/class-affiliates-totals.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-totals.php
+++ b/lib/core/class-affiliates-totals.php
@@ -64 +64 @@
+					// FIX: esc_html( $params )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::update_status( AFFILIATES_REFERRAL_STATUS_CLOSED, $params );
```

## Cross-verified false positives

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-edit.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-edit.php
+++ b/lib/core/affiliates-admin-affiliates-edit.php
@@ -49 +49 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate_user_id )   /* never interpolate raw */
 	$affiliate_user_id = $wpdb->get_var( $wpdb->prepare( "SELECT user_id FROM $affiliates_users_table WHERE affiliate_id = %d", intval( $affiliate_id ) ) );
```

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-edit.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-edit.php
+++ b/lib/core/affiliates-admin-affiliates-edit.php
@@ -357 +357 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $current_associated_user )   /* never interpolate raw */
 		$current_associated_user = $wpdb->get_row( $wpdb->prepare(" SELECT affiliate_id, user_id, user_login FROM $affiliates_users_table LEFT JOIN $wpdb->users ON $affiliates_users_table.user_id = $wpdb->users.ID WHERE affiliate_id = %d", intval( $affiliate_id ) ) );
```

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-edit.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-edit.php
+++ b/lib/core/affiliates-admin-affiliates-edit.php
@@ -360 +360 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( "DELETE FROM $affiliates_users_table WHERE affiliate_id = %d", intval( $affiliate_id ) ) );
```

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-edit.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-edit.php
+++ b/lib/core/affiliates-admin-affiliates-edit.php
@@ -366 +366 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				if ( $wpdb->query( $wpdb->prepare( "INSERT INTO $affiliates_users_table SET affiliate_id = %d, user_id = %d", intval( $affiliate_id ), intval( $new_associated_user->ID ) ) ) ) {
```

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-edit.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-edit.php
+++ b/lib/core/affiliates-admin-affiliates-edit.php
@@ -368 +368 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( "UPDATE $affiliates_table SET email = %s WHERE affiliate_id = %d", $new_associated_user->user_email, $affiliate_id ) );
```

### ⚫ SQLI — `lib/core/affiliates-admin-affiliates-remove.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/affiliates-admin-affiliates-remove.php
+++ b/lib/core/affiliates-admin-affiliates-remove.php
@@ -48 +48 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate_user_id )   /* never interpolate raw */
 	$affiliate_user_id = $wpdb->get_var( $wpdb->prepare( "SELECT user_id FROM $affiliates_users_table WHERE affiliate_id = %d", intval( $affiliate_id ) ) );
```

### ⚫ XSS — `lib/core/class-affiliates-contact.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-contact.php
+++ b/lib/core/class-affiliates-contact.php
@@ -179 +179 @@
+			// FIX: esc_html( $ext )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input id="affiliates-contact-form' . $ext . '-sender" name="sender" type="text" value="' . esc_attr( $sender ) . '"/>';
```

### ⚫ XSS — `lib/core/class-affiliates-contact.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/core/class-affiliates-contact.php
+++ b/lib/core/class-affiliates-contact.php
@@ -181 +181 @@
+			// FIX: esc_html( $ext )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input id="affiliates-contact-form' . $ext . '-email" name="email" type="text" value="' . esc_attr( $email ) . '"/>';
```

---

```
======================================
Round Summary

Target:          affiliates
Version:         6.0.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 8
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
