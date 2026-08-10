# Vulnerability Scan Report — `invite-anyone` v1.4.10

- Generated: 2026-08-10 11:27:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b4bffae733ae08f749977c8365f855fec2aec27e25acbca9313b17bc39b188a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/admin-panel.php:221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -221 +221 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'invite_anyone', $options );
```

### 🟢 HEADER_INJECTION — `by-email/by-email.php:1450` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $data)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -1450 +1450 @@
+// FIX: strip CR/LF and sanitize before header( $returned_data )
 setcookie( 'invite-anyone', wp_json_encode( $returned_data ), 0, '/' );
```

### 🟢 HEADER_INJECTION — `by-email/by-email.php:1481` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $data)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -1481 +1481 @@
+// FIX: strip CR/LF and sanitize before header( $returned_data )
 setcookie( 'invite-anyone', wp_json_encode( $returned_data ), 0, '/' );
```

### 🟢 HEADER_INJECTION — `by-email/by-email.php:1647` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $data)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -1647 +1647 @@
+// FIX: strip CR/LF and sanitize before header( $returned_data )
 setcookie( 'invite-anyone', wp_json_encode( $returned_data ), 0, '/' );
```

### 🟢 OPTIONS_WRITE — `invite-anyone.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/invite-anyone.php
+++ b/invite-anyone.php
@@ -96 +96 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'invite_anyone', $iaoptions );
```

### 🔶 SQL_INJECTION — `group-invites/group-invites.php:738` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `group-invites/group-invites.php:739` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ia_user_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/admin-panel.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -231 +231 @@
+		// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'general-settings' === $subpage ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'subpage', 'general-settings', $url_base ) ); ?>"><?php esc_html_e( 'General Settings', 'invite-anyone' ); ?></a>
```

### ⚫ XSS — `admin/admin-panel.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -232 +232 @@
+		// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'access-control' === $subpage ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'subpage', 'access-control', $url_base ) ); ?>"><?php esc_html_e( 'Access Control', 'invite-anyone' ); ?></a>
```

### ⚫ XSS — `admin/admin-panel.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -233 +233 @@
+		// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'cloudsponge' === $subpage ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'subpage', 'cloudsponge', $url_base ) ); ?>"><?php esc_html_e( 'Contact Picker', 'invite-anyone' ); ?></a>
```

### ⚫ XSS — `admin/admin-panel.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -234 +234 @@
+		// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'manage-invitations' === $subpage ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'subpage', 'manage-invitations', $url_base ) ); ?>"><?php esc_html_e( 'Manage Invitations', 'invite-anyone' ); ?></a>
```

### ⚫ XSS — `admin/admin-panel.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -235 +235 @@
+		// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'stats' === $subpage ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'subpage', 'stats', $url_base ) ); ?>"><?php esc_html_e( 'Stats', 'invite-anyone' ); ?></a>
```

### ⚫ XSS — `admin/admin-panel.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -244 +244 @@
+	// FIX: esc_html( $subpage )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="settings-section" value="<?php echo esc_attr( $subpage ); ?>" />
```

### ⚫ XSS — `admin/admin-panel.php:581` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-panel.php
+++ b/admin/admin-panel.php
@@ -581 +581 @@
+							// FIX: esc_html( $account_key )   /* or esc_attr / wp_kses_post depending on context */
 							<td><input type="text" id="cloudsponge-key" name="invite_anyone[cloudsponge_account_key]" value="<?php echo esc_attr( $account_key ? $account_key : $submitted_cs_key ); ?>" />
```

### ⚫ XSS — `by-email/by-email.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -146 +146 @@
+					// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 					jQuery("input#opt_out_email").val("<?php echo esc_js( str_replace( ' ', '+', $email ) ); ?>");
```

### ⚫ XSS — `by-email/by-email.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -206 +206 @@
+			// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 			jQuery("input#signup_email").val("<?php echo esc_js( str_replace( ' ', '+', $email ) ); ?>");
```

### ⚫ XSS — `by-email/by-email.php:1052` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/by-email/by-email.php
+++ b/by-email/by-email.php
@@ -1052 +1052 @@
+						// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 						<td class="col-email"><?php echo esc_html( $email ); ?></td>
```

---

```
======================================
Round Summary

Target:          invite-anyone
Version:         1.4.10
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 10
Root Cause:      update_option( 'invite_anyone', $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
