# Vulnerability Scan Report — `buddypress` v14.5.2

- Generated: 2026-07-30 08:26:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `36c0cd4bb1fc36b35f04453e4ff1d4ccd3c85371789895ff37057108bfd5cca3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 21 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 36 |

> Knowledge base has 71 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `bp-activity/classes/class-bp-rest-activity-endpoint.php:130` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-activity/classes/class-bp-rest-activity-endpoint.php
+++ b/bp-activity/classes/class-bp-rest-activity-endpoint.php
@@ -130 +130 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			'in'                => $request->get_param( 'include' ),
```

### 🟠 LFI — `bp-activity/classes/class-bp-rest-activity-endpoint.php:155` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-activity/classes/class-bp-rest-activity-endpoint.php
+++ b/bp-activity/classes/class-bp-rest-activity-endpoint.php
@@ -155 +155 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		if ( empty( $request->get_param( 'include' ) ) ) {
```

### 🟠 LFI — `bp-blogs/classes/class-bp-rest-blogs-endpoint.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-blogs/classes/class-bp-rest-blogs-endpoint.php
+++ b/bp-blogs/classes/class-bp-rest-blogs-endpoint.php
@@ -95 +95 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			'include_blog_ids' => $request->get_param( 'include' ),
```

### 🟠 RCE — `bp-groups/classes/class-bp-rest-group-membership-endpoint.php:401` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/bp-groups/classes/class-bp-rest-group-membership-endpoint.php
+++ b/bp-groups/classes/class-bp-rest-group-membership-endpoint.php
@@ -401 +401 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $action ) + allowlist
 			if ( ! call_user_func( 'groups_' . $action . '_member', $user->ID, $group_id, $bp_loggedin_user_id ) ) {
```

### 🟠 LFI — `bp-groups/classes/class-bp-rest-groups-endpoint.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-groups/classes/class-bp-rest-groups-endpoint.php
+++ b/bp-groups/classes/class-bp-rest-groups-endpoint.php
@@ -134 +134 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			'include'      => $request->get_param( 'include' ),
```

### 🟠 LFI — `bp-members/classes/class-bp-rest-members-endpoint.php:111` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-rest-members-endpoint.php
+++ b/bp-members/classes/class-bp-rest-members-endpoint.php
@@ -111 +111 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			'include'         => $request->get_param( 'include' ),
```

### 🟠 LFI — `bp-members/classes/class-bp-rest-members-endpoint.php:128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-rest-members-endpoint.php
+++ b/bp-members/classes/class-bp-rest-members-endpoint.php
@@ -128 +128 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		if ( empty( $request->get_param( 'include' ) ) ) {
```

### 🟠 LFI — `bp-members/classes/class-bp-rest-signup-endpoint.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-rest-signup-endpoint.php
+++ b/bp-members/classes/class-bp-rest-signup-endpoint.php
@@ -142 +142 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			'include'    => $request->get_param( 'include' ),
```

### 🟠 LFI — `bp-members/classes/class-bp-rest-signup-endpoint.php:150` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-rest-signup-endpoint.php
+++ b/bp-members/classes/class-bp-rest-signup-endpoint.php
@@ -150 +150 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		if ( empty( $request->get_param( 'include' ) ) ) {
```

### 🟠 XSS — `bp-messages/classes/class-bp-messages-notices-admin.php:220` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bp-messages/classes/class-bp-messages-notices-admin.php
+++ b/bp-messages/classes/class-bp-messages-notices-admin.php
@@ -220 +220 @@
+				// FIX: esc_html( $_GET['success'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div id="message" class="<?php echo isset( $_GET['success'] ) ? 'updated' : 'error'; ?> notice is-dismissible">
```

### 🟠 LFI — `bp-xprofile/classes/class-bp-xprofile-field.php:1222` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/classes/class-bp-xprofile-field.php
+++ b/bp-xprofile/classes/class-bp-xprofile-field.php
@@ -1222 +1222 @@
+				// FIX: use an allowlist; validate_file($message) and restrict to a known base dir
 				$message = sprintf( esc_html__( '%s require at least one option.', 'buddypress' ), $field_type->name );
```

### 🟠 LFI — `bp-xprofile/classes/class-bp-xprofile-field.php:1229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/classes/class-bp-xprofile-field.php
+++ b/bp-xprofile/classes/class-bp-xprofile-field.php
@@ -1229 +1229 @@
+				// FIX: use an allowlist; validate_file($message) and restrict to a known base dir
 				$message = sprintf( esc_html__( '%s require at least one option.', 'buddypress' ), $field_type->name );
```

### 🟠 LFI — `cli/src/templates/bootstrap-buddypress.php:19` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/cli/src/templates/bootstrap-buddypress.php
+++ b/cli/src/templates/bootstrap-buddypress.php
@@ -19 +19 @@
+	// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 	require_once getenv( 'BP_TESTS_DIR' ) . '/includes/loader.php';
```

### 🟡 XSS — `bp-activity/bp-activity-admin.php:671` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -671 +671 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `bp-members/classes/class-bp-members-admin.php:2536` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-members-admin.php
+++ b/bp-members/classes/class-bp-members-admin.php
@@ -2536 +2536 @@
+// FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
 echo bp_members_admin_format_xprofile_field_for_display( $field_value );
```

### 🟡 XSS — `bp-xprofile/classes/class-bp-xprofile-field-type-datebox.php:268` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/classes/class-bp-xprofile-field-type-datebox.php
+++ b/bp-xprofile/classes/class-bp-xprofile-field-type-datebox.php
@@ -268 +268 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters(
```

### 🟢 LFI — `bp-activity/bp-activity-template.php:352` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-template.php
+++ b/bp-activity/bp-activity-template.php
@@ -352 +352 @@
+// FIX: use an allowlist; validate_file($r['include']) and restrict to a known base dir
 if ( ! empty( $r['include'] ) && ( 'ham_only' === $r['spam'] ) ) {
```

### 🟢 XSS — `bp-core/admin/bp-core-admin-components.php:214` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bp-core/admin/bp-core-admin-components.php
+++ b/bp-core/admin/bp-core-admin-components.php
@@ -214 +214 @@
+// FIX: esc_html( $component_anchor_url )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $component_anchor_url( $component_view['action'], $component_view['view'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🟢 RCE — `bp-core/bp-core-caps.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/bp-core/bp-core-caps.php
+++ b/bp-core/bp-core-caps.php
@@ -358 +358 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $retval ) + allowlist
 $retval   = call_user_func_array( 'user_can', array( $user_id, $capability, $args ) );
```

### 🟢 HEADER_INJECTION — `bp-core/bp-core-functions.php:1618` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $message)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/bp-core/bp-core-functions.php
+++ b/bp-core/bp-core-functions.php
@@ -1618 +1618 @@
+// FIX: strip CR/LF and sanitize before header( $message )
 @setcookie( 'bp-message',      $message, time() + 60 * 60 * 24, COOKIEPATH, COOKIE_DOMAIN, is_ssl() );
```

### 🟢 HEADER_INJECTION — `bp-core/bp-core-rest-api.php:169` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $per_page/$response/$total)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/bp-core/bp-core-rest-api.php
+++ b/bp-core/bp-core-rest-api.php
@@ -169 +169 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', $total_items );
```

### 🟢 OPTIONS_WRITE — `bp-core/bp-core-wpabstraction.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bp-core/bp-core-wpabstraction.php
+++ b/bp-core/bp-core-wpabstraction.php
@@ -96 +96 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option_name, $value );
```

### 🟢 CONTENT_DELETE — `bp-core/classes/class-bp-invitation.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $where)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/bp-core/classes/class-bp-invitation.php
+++ b/bp-core/classes/class-bp-invitation.php
@@ -354 +354 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 return $wpdb->delete( BP_Invitation_Manager::get_table_name(), $where, $where_format );
```

### 🟢 CONTENT_DELETE — `bp-core/classes/class-bp-optout.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $where)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/bp-core/classes/class-bp-optout.php
+++ b/bp-core/classes/class-bp-optout.php
@@ -269 +269 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 return $wpdb->delete( self::get_table_name(), $where, $where_format );
```

### 🟢 SQLI — `bp-friends/classes/class-bp-friends-friendship.php:1036` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $friendship_ids)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/bp-friends/classes/class-bp-friends-friendship.php
+++ b/bp-friends/classes/class-bp-friends-friendship.php
@@ -1036 +1036 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results( "SELECT * FROM {$bp->friends->table_name} WHERE id IN ({$friendship_ids})" );
```

### 🟢 LFI — `bp-groups/bp-groups-admin.php:1329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $user_ids)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -1329 +1329 @@
+// FIX: use an allowlist; validate_file($users) and restrict to a known base dir
 $users     = new WP_User_Query( array( 'blog_id' => 0, 'include' => $user_ids ) );
```

### 🟢 RCE — `bp-groups/bp-groups-functions.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-functions.php
+++ b/bp-groups/bp-groups-functions.php
@@ -198 +198 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 extract( $args, EXTR_SKIP );
```

### 🟢 SQLI — `bp-groups/bp-groups-functions.php:2610` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $meta_key)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-functions.php
+++ b/bp-groups/bp-groups-functions.php
@@ -2610 +2610 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $keys )   /* never interpolate raw */
 $keys       = $wpdb->get_col( $query );
```

### 🟢 SQLI — `bp-members/classes/class-bp-signup.php:392` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $args)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-signup.php
+++ b/bp-members/classes/class-bp-signup.php
@@ -392 +392 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $paged_signup_ids )   /* never interpolate raw */
 $paged_signup_ids = $wpdb->get_col( $paged_signups_sql );
```

### 🟢 LFI — `bp-members/classes/class-bp-signup.php:825` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $signup_ids)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-signup.php
+++ b/bp-members/classes/class-bp-signup.php
@@ -825 +825 @@
+// FIX: use an allowlist; validate_file($signup_ids) and restrict to a known base dir
 'include' => $signup_ids,
```

### 🟢 LFI — `bp-members/classes/class-bp-signup.php:928` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $signup_ids)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-signup.php
+++ b/bp-members/classes/class-bp-signup.php
@@ -928 +928 @@
+// FIX: use an allowlist; validate_file($signup_ids) and restrict to a known base dir
 'include' => $signup_ids,
```

### 🟢 CONTENT_DELETE — `bp-notifications/classes/class-bp-notifications-notification.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $where)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/bp-notifications/classes/class-bp-notifications-notification.php
+++ b/bp-notifications/classes/class-bp-notifications-notification.php
@@ -286 +286 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 return $wpdb->delete( buddypress()->notifications->table_name, $where, $where_format );
```

### 🟢 SQLI — `bp-notifications/classes/class-bp-notifications-notification.php:737` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $args)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/bp-notifications/classes/class-bp-notifications-notification.php
+++ b/bp-notifications/classes/class-bp-notifications-notification.php
@@ -737 +737 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `bp-notifications/classes/class-bp-notifications-notification.php:1060` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $items)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/bp-notifications/classes/class-bp-notifications-notification.php
+++ b/bp-notifications/classes/class-bp-notifications-notification.php
@@ -1060 +1060 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->query( "DELETE FROM {$bp->notifications->table_name} WHERE {$conditions}" );
```

### 🟢 PRIVILEGE_ESCALATION — `bp-settings/actions/general.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/bp-settings/actions/general.php
+++ b/bp-settings/actions/general.php
@@ -187 +187 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 if ( ( false === $email_error ) && ( false === $pass_error ) && ( wp_update_user( $update_user ) ) ) {
```

### 🟢 LFI — `bp-templates/bp-legacy/buddypress-functions.php:1061` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/bp-templates/bp-legacy/buddypress-functions.php
+++ b/bp-templates/bp-legacy/buddypress-functions.php
@@ -1061 +1061 @@
+// FIX: use an allowlist; validate_file($activity_args) and restrict to a known base dir
 $activity_args = array( 'include' => $activity_id );
```

### 🟢 SQLI — `bp-xprofile/classes/class-bp-xprofile-field.php:1034` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $field_name)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/classes/class-bp-xprofile-field.php
+++ b/bp-xprofile/classes/class-bp-xprofile-field.php
@@ -1034 +1034 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 $id = $wpdb->get_var( $sql );
```

### 🔵 PATH_TRAVERSAL — `bp-core/bp-core-avatars.php:2443` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/bp-core/bp-core-avatars.php
+++ b/bp-core/bp-core-avatars.php
@@ -2443 +2443 @@
+			// FIX: sanitize_file_name( basename( $avatar ) ) + base-dir containment check
 			rename( $avatar->path, $full_avatar_path );
```

### 🔵 LFI — `bp-groups/bp-groups-admin.php:742` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -742 +742 @@
+		// FIX: use an allowlist; validate_file($group_ids) and restrict to a known base dir
 		'include'     => $group_ids,
```

### 🔵 LFI — `bp-templates/bp-nouveau/includes/activity/ajax.php:590` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/bp-templates/bp-nouveau/includes/activity/ajax.php
+++ b/bp-templates/bp-nouveau/includes/activity/ajax.php
@@ -590 +590 @@
+	// FIX: use an allowlist; validate_file($activity_id) and restrict to a known base dir
 	if ( bp_has_activities( array( 'include' => $activity_id, 'show_hidden' => $is_private ) ) ) {
```

### ⚪ XSS — `bp-groups/bp-groups-template.php:230` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-template.php
+++ b/bp-groups/bp-groups-template.php
@@ -230 +230 @@
+	// FIX: esc_html( $group_type )   /* or esc_attr / wp_kses_post depending on context */
 	echo bp_get_group_type_directory_link( $group_type );
```

### ⚪ XSS — `bp-members/bp-members-template.php:2284` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/bp-members/bp-members-template.php
+++ b/bp-members/bp-members-template.php
@@ -2284 +2284 @@
+	// FIX: esc_html( $member_type )   /* or esc_attr / wp_kses_post depending on context */
 	echo bp_get_member_type_directory_link( $member_type );
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `bp-members/classes/class-bp-rest-members-endpoint.php:699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-rest-members-endpoint.php
+++ b/bp-members/classes/class-bp-rest-members-endpoint.php
@@ -699 +699 @@
+					// FIX: json_decode($activity_data) OR unserialize($activity_data, ['allowed_classes' => false])
 					$activity_data = maybe_unserialize( $user->latest_update );
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -690 +690 @@
+		// FIX: esc_html( $aids )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button-primary" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'action' => 'do_delete', 'aid' => implode( ',', $aids ) ), $base_url ), 'bp-activities-delete' ) ); ?>"><?php esc_html_e( 'Delete Permanently', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -691 +691 @@
+		// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button" href="<?php echo esc_attr( $base_url ); ?>"><?php esc_html_e( 'Cancel', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:746` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -746 +746 @@
+			// FIX: esc_html( $_REQUEST['aid'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( esc_html__( 'Editing Activity (ID #%s)', 'buddypress' ), esc_html( number_format_i18n( (int) $_REQUEST['aid'] ) ) );
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -754 +754 @@
+			// FIX: esc_html( $form_url )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo esc_url( $form_url ); ?>" id="bp-activities-edit-form" method="post">
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -877 +877 @@
+				// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="submitdelete deletion" href="<?php echo esc_url( wp_nonce_url( add_query_arg( 'action', 'delete', $base_url ), 'bp-activities-delete' ) ); ?>"><?php esc_html_e( 'Delete Permanently', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:1151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -1151 +1151 @@
+				// FIX: esc_html( $_REQUEST['aid'] )   /* or esc_attr / wp_kses_post depending on context */
 				printf( esc_html__( 'Activity related to ID #%s', 'buddypress' ), esc_html( number_format_i18n( (int) $_REQUEST['aid'] ) ) );
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:1161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -1161 +1161 @@
+					// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					printf( esc_html__( 'Search results for &#8220;%s&#8221;', 'buddypress' ), esc_html( wp_html_excerpt( stripslashes( $_REQUEST['s'] ), 50 ) ) );
```

### ⚫ XSS — `bp-activity/bp-activity-admin.php:1171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/bp-activity-admin.php
+++ b/bp-activity/bp-activity-admin.php
@@ -1171 +1171 @@
+			// FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="moderated" class="<?php echo ( ! empty( $_REQUEST['error'] ) ) ? 'error' : 'updated'; ?> notice is-dismissible"><p><?php echo implode( "<br/>\n", array_map( 'esc_html', $messages ) ); ?></p></div>
```

### ⚫ XSS — `bp-activity/classes/class-bp-activity-list-table.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity/classes/class-bp-activity-list-table.php
+++ b/bp-activity/classes/class-bp-activity-list-table.php
@@ -530 +530 @@
+								// FIX: esc_html( $action_key )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr( $action_key ); ?>" <?php selected( $action_key,  $selected ); ?>><?php echo esc_html( $action_values[ 'value' ] ); ?></option>
```

### ⚫ XSS — `bp-blogs/bp-blogs-template.php:1032` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-blogs/bp-blogs-template.php
+++ b/bp-blogs/bp-blogs-template.php
@@ -1032 +1032 @@
+		// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST['s'] ). '" name="search_terms" />';
```

### ⚫ XSS — `bp-blogs/bp-blogs-template.php:1036` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-blogs/bp-blogs-template.php
+++ b/bp-blogs/bp-blogs-template.php
@@ -1036 +1036 @@
+		// FIX: esc_html( $_REQUEST['letter'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="selected_letter" value="' . esc_attr( $_REQUEST['letter'] ) . '" name="selected_letter" />';
```

### ⚫ XSS — `bp-blogs/bp-blogs-template.php:1040` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-blogs/bp-blogs-template.php
+++ b/bp-blogs/bp-blogs-template.php
@@ -1040 +1040 @@
+		// FIX: esc_html( $_REQUEST['blogs_search'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST['blogs_search'] ) . '" name="search_terms" />';
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:650` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -650 +650 @@
+			// FIX: esc_html( $form_url )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo esc_url( $form_url ); ?>" id="bp-groups-edit-form" method="post">
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -769 +769 @@
+		// FIX: esc_html( $gids )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button-primary" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'action' => 'do_delete', 'gid' => implode( ',', $gids ) ), $base_url ), 'bp-groups-delete' ) ); ?>"><?php esc_html_e( 'Delete Permanently', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -770 +770 @@
+		// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button" href="<?php echo esc_attr( $base_url ); ?>"><?php esc_html_e( 'Cancel', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -825 +825 @@
+			// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			<span class="subtitle"><?php printf( esc_html__( 'Search results for &#8220;%s&#8221;', 'buddypress' ), esc_html( wp_html_excerpt( stripslashes( $_REQUEST['s'] ), 50 ) ) ); ?></span>
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:832` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -832 +832 @@
+			// FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="moderated" class="<?php echo esc_attr( ( ! empty( $_REQUEST['error'] ) ) ? 'error' : 'updated' ); ?> notice is-dismissible"><p><?php echo implode( "<br/>\n", array_map( 'esc_html', $messages ) ); ?></p></div>
```

### ⚫ XSS — `bp-groups/bp-groups-admin.php:1148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-admin.php
+++ b/bp-groups/bp-groups-admin.php
@@ -1148 +1148 @@
+				// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="submitdelete deletion" href="<?php echo esc_url( wp_nonce_url( add_query_arg( 'action', 'delete', $base_url ), 'bp-groups-delete' ) ); ?>"><?php esc_html_e( 'Delete Group', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-groups/bp-groups-template.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-template.php
+++ b/bp-groups/bp-groups-template.php
@@ -177 +177 @@
+	// FIX: esc_html( $group_type )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_url( bp_get_group_type_directory_permalink( $group_type ) );
```

### ⚫ XSS — `bp-groups/bp-groups-template.php:3882` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-template.php
+++ b/bp-groups/bp-groups-template.php
@@ -3882 +3882 @@
+		// FIX: esc_html( $_REQUEST[ $query_arg ] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST[ $query_arg ] ) . '" name="search_terms" />';
```

### ⚫ XSS — `bp-groups/bp-groups-template.php:3886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-template.php
+++ b/bp-groups/bp-groups-template.php
@@ -3886 +3886 @@
+		// FIX: esc_html( $_REQUEST['letter'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="selected_letter" value="' . esc_attr( $_REQUEST['letter'] ) . '" name="selected_letter" />';
```

### ⚫ XSS — `bp-groups/bp-groups-template.php:3890` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-groups/bp-groups-template.php
+++ b/bp-groups/bp-groups-template.php
@@ -3890 +3890 @@
+		// FIX: esc_html( $_REQUEST['groups_search'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST['groups_search'] ) . '" name="search_terms" />';
```

### ⚫ XSS — `bp-members/bp-members-template.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/bp-members-template.php
+++ b/bp-members/bp-members-template.php
@@ -167 +167 @@
+	// FIX: esc_html( $member_type )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_url( bp_get_member_type_directory_permalink( $member_type ) );
```

### ⚫ XSS — `bp-members/bp-members-template.php:1400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/bp-members-template.php
+++ b/bp-members/bp-members-template.php
@@ -1400 +1400 @@
+		// FIX: esc_html( $_REQUEST[ $query_arg ] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST[ $query_arg ] ) . '" name="search_terms" />';
```

### ⚫ XSS — `bp-members/bp-members-template.php:1404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/bp-members-template.php
+++ b/bp-members/bp-members-template.php
@@ -1404 +1404 @@
+		// FIX: esc_html( $_REQUEST['letter'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="selected_letter" value="' . esc_attr( $_REQUEST['letter'] ) . '" name="selected_letter" />';
```

### ⚫ XSS — `bp-members/bp-members-template.php:1408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/bp-members-template.php
+++ b/bp-members/bp-members-template.php
@@ -1408 +1408 @@
+		// FIX: esc_html( $_REQUEST['members_search'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="search_terms" value="' . esc_attr( $_REQUEST['members_search'] ) . '" name="search_terms" />';
```

### ⚫ XSS — `bp-members/classes/class-bp-members-admin.php:1209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-members-admin.php
+++ b/bp-members/classes/class-bp-members-admin.php
@@ -1209 +1209 @@
+					// FIX: esc_html( $wp_http_referer )   /* or esc_attr / wp_kses_post depending on context */
 					<p><a href="<?php echo esc_url( $wp_http_referer ); ?>"><?php esc_html_e( '&larr; Back to Users', 'buddypress' ); ?></a></p>
```

### ⚫ XSS — `bp-members/classes/class-bp-members-admin.php:2352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-members-admin.php
+++ b/bp-members/classes/class-bp-members-admin.php
@@ -2352 +2352 @@
+				// FIX: esc_html( $usersearch )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<span class="subtitle">' . esc_html__( 'Search results for &#8220;%s&#8221;', 'buddypress' ) . '</span>', esc_html( $usersearch ) );
```

### ⚫ XSS — `bp-members/classes/class-bp-members-admin.php:3250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-members/classes/class-bp-members-admin.php
+++ b/bp-members/classes/class-bp-members-admin.php
@@ -3250 +3250 @@
+				// FIX: esc_html( $usersearch )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<span class="subtitle">' . esc_html__( 'Search results for &#8220;%s&#8221;', 'buddypress' ) . '</span>', esc_html( $usersearch ) );
```

### ⚫ XSS — `bp-templates/bp-legacy/buddypress-functions.php:988` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-templates/bp-legacy/buddypress-functions.php
+++ b/bp-templates/bp-legacy/buddypress-functions.php
@@ -988 +988 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	exit( json_encode( $result ) );
```

### ⚫ XSS — `bp-templates/bp-legacy/buddypress/activity/post-form.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-templates/bp-legacy/buddypress/activity/post-form.php
+++ b/bp-templates/bp-legacy/buddypress/activity/post-form.php
@@ -58 +58 @@
+			// FIX: esc_html( $_GET['r'] )   /* or esc_attr / wp_kses_post depending on context */
 			><?php if ( isset( $_GET['r'] ) ) : ?>@<?php echo esc_textarea( $_GET['r'] ); ?> <?php endif; ?></textarea>
```

### ⚫ XSS — `bp-xprofile/bp-xprofile-admin.php:559` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/bp-xprofile-admin.php
+++ b/bp-xprofile/bp-xprofile-admin.php
@@ -559 +559 @@
+		// FIX: esc_html( $group_id )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button-primary" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'mode' => 'do_delete_group', 'group_id' => $group_id ), $base_url ), 'bp_xprofile_delete_group' ) ); ?>"><?php esc_html_e( 'Delete Permanently', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-xprofile/bp-xprofile-admin.php:560` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/bp-xprofile-admin.php
+++ b/bp-xprofile/bp-xprofile-admin.php
@@ -560 +560 @@
+		// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button" href="<?php echo esc_attr( $base_url ); ?>"><?php esc_html_e( 'Cancel', 'buddypress' ) ?></a>
```

### ⚫ XSS — `bp-xprofile/bp-xprofile-admin.php:827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/bp-xprofile-admin.php
+++ b/bp-xprofile/bp-xprofile-admin.php
@@ -827 +827 @@
+		// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo esc_url( $base_url ); ?>" method="get">
```

### ⚫ XSS — `bp-xprofile/bp-xprofile-admin.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-xprofile/bp-xprofile-admin.php
+++ b/bp-xprofile/bp-xprofile-admin.php
@@ -841 +841 @@
+				// FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="button" href="<?php echo esc_attr( $base_url ); ?>"><?php esc_html_e( 'Cancel', 'buddypress' ); ?></a>
```

---

```
======================================
Round Summary

Target:          buddypress
Version:         14.5.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      42  FalsePositives(x-verified): 36
Root Cause:      'in'                => $request->get_param( 'include' ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
