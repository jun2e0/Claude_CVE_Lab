# Vulnerability Scan Report — `builderall-cheetah-for-wp` v3.0.2

- Generated: 2026-08-09 22:33:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8bad468b1370231d495c1f48923b06d7988c14033d38e03cec99529d6dfd5b8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/class-ba-cheetah-ajax.php:255` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-ajax.php
+++ b/classes/class-ba-cheetah-ajax.php
@@ -255 +255 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo BACheetahUtils::json_encode( $result );
```

### 🟢 OPTIONS_WRITE — `classes/class-ba-cheetah-authentication.php:61` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $email)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-authentication.php
+++ b/classes/class-ba-cheetah-authentication.php
@@ -61 +61 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('_ba_cheetah_pro_email', $user_email);
```

### 🟢 OPTIONS_WRITE — `classes/class-ba-cheetah-authentication.php:501` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-authentication.php
+++ b/classes/class-ba-cheetah-authentication.php
@@ -501 +501 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('_ba_cheetah_pro_email', $user_email);
```

### 🟢 RCE — `classes/class-ba-cheetah-model.php:4234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $form)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-model.php
+++ b/classes/class-ba-cheetah-model.php
@@ -4234 +4234 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $settings ) + allowlist
 $settings->$name = call_user_func_array( $fields[ $name ]['sanitize'], array( $value ) );
```

### 🟢 OPTIONS_WRITE — `classes/class-ba-cheetah-model.php:7226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-model.php
+++ b/classes/class-ba-cheetah-model.php
@@ -7226 +7226 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( $key, $value );
```

### 🟢 OPTIONS_WRITE — `classes/class-ba-cheetah-model.php:7232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-model.php
+++ b/classes/class-ba-cheetah-model.php
@@ -7232 +7232 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $key, $value );
```

### 🔵 OPTIONS_WRITE — `classes/class-ba-cheetah-admin-settings.php:697` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-admin-settings.php
+++ b/classes/class-ba-cheetah-admin-settings.php
@@ -697 +697 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( '_ba_cheetah_enable_fa_pro', $enable_fa_pro );
```

### 🔵 RCE — `classes/class-ba-cheetah-ajax.php:239` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-ajax.php
+++ b/classes/class-ba-cheetah-ajax.php
@@ -239 +239 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 		$result = apply_filters( 'ba_cheetah_ajax_' . $action['action'], call_user_func_array( $action['method'], $args ), $keys_args );
```

### 🔵 XSS — `includes/admin-settings-pro.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-pro.php
+++ b/includes/admin-settings-pro.php
@@ -39 +39 @@
+					// FIX: esc_html( $sent )   /* or esc_attr / wp_kses_post depending on context */
 					<p class="pro-block sub-title-pro" <?php if($sent == 1) : echo 'style="display:none;"'; endif; ?>><?php echo __('Are you a PRO user? If so, please click on the button below to generate the Token and active your Builderall Builder PRO.'); ?></p>
```

### 🔵 XSS — `includes/admin-settings-pro.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-pro.php
+++ b/includes/admin-settings-pro.php
@@ -44 +44 @@
+						// FIX: esc_html( $sent )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="pro-block token" <?php if($sent == null) : echo 'style="display:none;"'; endif; ?>>
```

### 🔵 XSS — `includes/admin-settings-pro.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-pro.php
+++ b/includes/admin-settings-pro.php
@@ -70 +70 @@
+						// FIX: esc_html( $sent )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="pro-block button-token"  <?php if($sent == 1) : echo 'style="display:none;"'; endif; ?>>
```

### 🔶 FILE_UPLOAD — `classes/class-ba-cheetah-admin-settings.php:591` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_supercharge (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/class-ba-cheetah-admin-settings.php:676` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_enabled_icons (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `extensions/ba-cheetah-builderall-templates/classes/class-ba-cheetah-templates.php:9` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in get_ba_templates (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `extensions/ba-cheetah-user-templates/classes/class-ba-cheetah-user-templates-admin-edit.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/extensions/ba-cheetah-user-templates/classes/class-ba-cheetah-user-templates-admin-edit.php
+++ b/extensions/ba-cheetah-user-templates/classes/class-ba-cheetah-user-templates-admin-edit.php
@@ -42 +42 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $args, home_url() ) )
 			wp_redirect( admin_url( '/edit.php?' . http_build_query( $args ) ) );
```

### ⚫ XSS — `classes/class-ba-cheetah-admin-settings.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-admin-settings.php
+++ b/classes/class-ba-cheetah-admin-settings.php
@@ -265 +265 @@
+			// FIX: esc_html( $nameClass )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="updated'.esc_attr($nameClass).'"><p>' . __( 'Settings updated!', 'ba-cheetah' ) . '</p></div>';
```

### ⚫ SQLI — `classes/class-ba-cheetah-auto-suggest.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-auto-suggest.php
+++ b/classes/class-ba-cheetah-auto-suggest.php
@@ -247 +247 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 		$users = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->users} WHERE user_login LIKE %s", '%' . $like . '%' ) );
```

### ⚫ SQLI — `classes/class-ba-cheetah-auto-suggest.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-ba-cheetah-auto-suggest.php
+++ b/classes/class-ba-cheetah-auto-suggest.php
@@ -321 +321 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
 		$posts = $wpdb->get_results( $wpdb->prepare( $query, '%' . esc_sql( $like ) . '%' ) );
```

---

```
======================================
Round Summary

Target:          builderall-cheetah-for-wp
Version:         3.0.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 4
Root Cause:      echo BACheetahUtils::json_encode( $result );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
