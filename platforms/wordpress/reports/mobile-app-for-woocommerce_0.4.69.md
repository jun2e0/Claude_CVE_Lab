# Vulnerability Scan Report — `mobile-app-for-woocommerce` v0.4.69

- Generated: 2026-08-28 07:19:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `79d1f4d41303a60fafa6be118318249a2f6af33e82c9135224c80a3d43b54266`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🔶 axis_review | 3 |
| 🧭 sweep_review | 3 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `Controllers/AuthController.php:757` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_password with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_password

**Suggested fix (diff):**

```diff
--- a/Controllers/AuthController.php
+++ b/Controllers/AuthController.php
@@ -757 +757 @@
+            // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
             wp_set_password($request->get_param('newPassword'), $user_data->ID);
```

### 🟠 CONTENT_DELETE — `Controllers/AuthController.php:818` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_user`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_user with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_user

**Suggested fix (diff):**

```diff
--- a/Controllers/AuthController.php
+++ b/Controllers/AuthController.php
@@ -818 +818 @@
+            // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
             wp_delete_user($userId, $reAssignUserId);
```

### 🟠 OPTIONS_WRITE — `includes/Coupon.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Coupon.php
+++ b/includes/Coupon.php
@@ -81 +81 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option(self::$settings_option_key, ['rule' => esc_attr($request->get_param('rule')), 'coupon' => absint($request->get_param('coupon'))]);
```

### 🟠 OPTIONS_WRITE — `includes/CustomCssJs.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/CustomCssJs.php
+++ b/includes/CustomCssJs.php
@@ -55 +55 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option(self::settings_option_key, ['css' => $request->get_param('css'), 'js' => $request->get_param('js'), 'in_footer' => $request->get_param('in_footer')]);
```

### 🟠 OPTIONS_WRITE — `includes/Dashboard.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Dashboard.php
+++ b/includes/Dashboard.php
@@ -119 +119 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option(self::$token_option_name, $request->get_param('token'));
```

### 🟠 OPTIONS_WRITE — `includes/Dashboard.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Dashboard.php
+++ b/includes/Dashboard.php
@@ -125 +125 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option(self::$token_option_name, $request->get_param('token'));
```

### 🟠 OPTIONS_WRITE — `includes/Dashboard.php:358` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Dashboard.php
+++ b/includes/Dashboard.php
@@ -358 +358 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option(self::$apply_only_warning, $request->get_param('appOnlyWarning'));
```

### 🟢 PATH_TRAVERSAL — `Controllers/MediaController.php:353` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/Controllers/MediaController.php
+++ b/Controllers/MediaController.php
@@ -353 +353 @@
+// FIX: sanitize_file_name( basename( $attachment ) ) + base-dir containment check
 if (!copy($attachment->guid, $new_file_path))
```

### 🟢 OPTIONS_WRITE — `Controllers/Visibility.php:240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/Controllers/Visibility.php
+++ b/Controllers/Visibility.php
@@ -240 +240 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("shopapper_product_attribute_hide-$id", 'yes' === $shopapper_hide ? 'yes' : 'no');
```

### 🟢 OPTIONS_WRITE — `includes/Swings.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $meta_id/$meta_key/$object_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Swings.php
+++ b/includes/Swings.php
@@ -37 +37 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::usersOptionKey, $users);
```

### ⚪ PRIVILEGE_ESCALATION — `Controllers/AuthController.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Controllers/AuthController.php
+++ b/Controllers/AuthController.php
@@ -402 +402 @@
+        // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
         $user->set_role('customer');
```

### 🔶 RCE — `Controllers/Webhook.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from REST-PARAM in webhook_send_push_notification - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Helper.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in login_via_user_id - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Helper.php:146` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in login_via_user_id - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `Controllers\AuthController.php:523` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST MAFW_CLIENT_ROUTE /login -> login`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST MAFW_CLIENT_ROUTE /login reaches login() with NO authorization guard, and that path touches login_via_user_id() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `Controllers\AuthController.php:742` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST MAFW_CLIENT_ROUTE /change-password -> change_password`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST MAFW_CLIENT_ROUTE /change-password reaches change_password() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `Controllers\AuthController.php:770` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST MAFW_CLIENT_ROUTE /lost-password -> lost_password`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST MAFW_CLIENT_ROUTE /lost-password reaches lost_password() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `Controllers/Webhook.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/Controllers/Webhook.php
+++ b/Controllers/Webhook.php
@@ -73 +73 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 wp_remote_post($url, $args);
```

### ⚫ XSS — `Controllers/AuthController.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Controllers/AuthController.php
+++ b/Controllers/AuthController.php
@@ -233 +233 @@
+                                                                    // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                                                                     value="<?php echo isset($user->ID) ? esc_attr(get_user_meta($user->ID, self::$phone_country_code_user_meta_key, true)) : ''; ?>"
```

### ⚫ XSS — `Controllers/AuthController.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Controllers/AuthController.php
+++ b/Controllers/AuthController.php
@@ -236 +236 @@
+                           // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo isset($user->ID) ? esc_attr(get_user_meta($user->ID, self::$phone_number_user_meta_key, true)) : ''; ?>"/>
```

---

```
======================================
Round Summary

Target:          mobile-app-for-woocommerce
Version:         0.4.69
Finding:         auth_bypass via wp_set_password
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 3
Root Cause:      wp_set_password($request->get_param('newPassword'), $user_data->ID);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
