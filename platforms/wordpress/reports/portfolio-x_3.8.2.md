# Vulnerability Scan Report — `portfolio-x` v3.8.2

- Generated: 2026-09-16 05:55:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `741452bbae6b57c8eb52aa53e532b6cc9eb7c4558b42cc6b8caef3c51ae1254a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🔶 axis_review | 11 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 12 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `inc/option-tree/includes/ot-settings-api.php:626` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-settings-api.php
+++ b/inc/option-tree/includes/ot-settings-api.php
@@ -626 +626 @@
+                // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
                 $settings = isset( $_POST[$setting['id'] . '_settings_array'] ) ? unserialize( ot_decode( $_POST[$setting['id'] . '_settings_array'] ) ) : array();
```

### 🟠 DESERIALIZE — `inc/option-tree/includes/ot-settings-api.php:666` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-settings-api.php
+++ b/inc/option-tree/includes/ot-settings-api.php
@@ -666 +666 @@
+                // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
                 $settings = isset( $_POST[$setting['id'] . '_settings_array'] ) ? unserialize( ot_decode( $_POST[$setting['id'] . '_settings_array'] ) ) : array();
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:616` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -616 +616 @@
+      // FIX: esc_html( $_REQUEST['count'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_sections_view( ot_settings_id() . '[sections]', $_REQUEST['count'] );
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:625` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -625 +625 @@
+      // FIX: esc_html( $_REQUEST['name'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_settings_view( $_REQUEST['name'], $_REQUEST['count'] );
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:634` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -634 +634 @@
+      // FIX: esc_html( $_REQUEST['name'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_settings_view( $_REQUEST['name'] . '[settings]', $_REQUEST['count'] );
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:643` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -643 +643 @@
+      // FIX: esc_html( $_REQUEST['name'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_contextual_help_view( $_REQUEST['name'], $_REQUEST['count'] );
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:652` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -652 +652 @@
+      // FIX: esc_html( $_REQUEST['name'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_choices_view( $_REQUEST['name'], $_REQUEST['count'] );
```

### 🟠 XSS — `inc/option-tree/ot-loader.php:661` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -661 +661 @@
+      // FIX: esc_html( $_REQUEST['count'] )   /* or esc_attr / wp_kses_post depending on context */
       echo ot_layout_view( $_REQUEST['count'] );
```

### 🟢 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1417` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1417 +1417 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( ot_options_id(), $new_options );
```

### 🟢 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:5144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $std/$value)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -5144 +5144 @@
+// FIX: json_decode($std) OR unserialize($std, ['allowed_classes' => false])
 $std = maybe_unserialize( $std );
```

### 🔵 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1283` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1283 +1283 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_settings_id(), $settings );
```

### 🔵 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:1301` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1301 +1301 @@
+      // FIX: json_decode($textarea) OR unserialize($textarea, ['allowed_classes' => false])
       $textarea = isset( $_POST['import_settings'] ) ? unserialize( ot_decode( $_POST['import_settings'] ) ) : '';
```

### 🔵 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1308` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1308 +1308 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_settings_id(), $textarea );
```

### 🔵 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:1325` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1325 +1325 @@
+      // FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
       $options = isset( $_POST['import_data'] ) ? unserialize( ot_decode( $_POST['import_data'] ) ) : '';
```

### 🔵 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1354` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1354 +1354 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_options_id(), $options );
```

### 🔵 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:1373` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1373 +1373 @@
+      // FIX: json_decode($layouts) OR unserialize($layouts, ['allowed_classes' => false])
       $layouts = isset( $_POST['import_layouts'] ) ? unserialize( ot_decode( $_POST['import_layouts'] ) ) : '';
```

### 🔵 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:1389` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1389 +1389 @@
+            // FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
             $options = unserialize( ot_decode( $value ) );
```

### 🔵 DESERIALIZE — `inc/option-tree/includes/ot-functions-admin.php:1412` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1412 +1412 @@
+          // FIX: json_decode($new_options) OR unserialize($new_options, ['allowed_classes' => false])
           $new_options = unserialize( ot_decode( $layouts[$layouts['active_layout']] ) );
```

### 🔵 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1422` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1422 +1422 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_layouts_id(), $layouts );
```

### 🔵 OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:2054` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -2054 +2054 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_settings_id(), $settings );
```

### 🔵 DESERIALIZE — `inc/option-tree/ot-loader.php:670` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -670 +670 @@
+      // FIX: json_decode($_REQUEST['name']) OR unserialize($_REQUEST['name'], ['allowed_classes' => false])
       ot_list_item_view( $_REQUEST['name'], $_REQUEST['count'], array(), $_REQUEST['post_id'], $_REQUEST['get_option'], unserialize( ot_decode( $_REQUEST['settings'] ) ), $_REQUEST['type'] );
```

### 🔵 DESERIALIZE — `inc/option-tree/ot-loader.php:679` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -679 +679 @@
+      // FIX: json_decode($_REQUEST['name']) OR unserialize($_REQUEST['name'], ['allowed_classes' => false])
       ot_social_links_view( $_REQUEST['name'], $_REQUEST['count'], array(), $_REQUEST['post_id'], $_REQUEST['get_option'], unserialize( ot_decode( $_REQUEST['settings'] ) ), $_REQUEST['type'] );
```

### ⚪ OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1099` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1099 +1099 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( ot_settings_id(), $settings );
```

### ⚪ OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:1123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1123 +1123 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_options_id(), $options );
```

### ⚪ OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:5396` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -5396 +5396 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( ot_settings_id(), $settings );
```

### ⚪ OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:5428` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -5428 +5428 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( ot_options_id(), $options );
```

### ⚪ OPTIONS_WRITE — `inc/option-tree/includes/ot-functions-admin.php:5458` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -5458 +5458 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( ot_layouts_id(), $layouts );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcld-functions.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sort-posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax qcld_custom_sort_posts() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `inc/option-tree/includes/ot-functions-admin.php:909` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_ID reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `qcld-scripts.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=qcld_port_custom_css)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/ot-loader.php:670` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/ot-loader.php:679` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `class-plugin-deactivate-feedback.php:407` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpbot_deactivation_reason_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `class-plugin-deactivate-feedback.php:411` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpbot_deactivation_details_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/includes/ot-cleanup-api.php:163` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/includes/ot-functions-admin.php:913` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/includes/ot-functions-admin.php:5428` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/option-tree/includes/ot-functions-admin.php:5458` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `inc/option-tree/includes/ot-functions-admin.php:5089` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from REST-PARAM in ot_decode - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/option-tree/ot-loader.php:771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/ot-loader.php
+++ b/inc/option-tree/ot-loader.php
@@ -771 +771 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array(
```

### ⚫ DESERIALIZE — `inc/option-tree/includes/ot-meta-box-api.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-meta-box-api.php
+++ b/inc/option-tree/includes/ot-meta-box-api.php
@@ -248 +248 @@
+            // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
             $settings = isset( $_POST[$field['id'] . '_settings_array'] ) ? unserialize( ot_decode( $_POST[$field['id'] . '_settings_array'] ) ) : array();
```

### ⚫ DESERIALIZE — `inc/option-tree/includes/ot-meta-box-api.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-meta-box-api.php
+++ b/inc/option-tree/includes/ot-meta-box-api.php
@@ -281 +281 @@
+            // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
             $settings = isset( $_POST[$field['id'] . '_settings_array'] ) ? unserialize( ot_decode( $_POST[$field['id'] . '_settings_array'] ) ) : array();
```

### ⚫ OPEN_REDIRECT — `inc/option-tree/includes/ot-functions-admin.php:1313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1313 +1313 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $message, home_url() ) )
       wp_redirect( esc_url_raw( add_query_arg( array( 'action' => 'import-settings', 'message' => $message ), $_POST['_wp_http_referer'] ) ) );
```

### ⚫ OPEN_REDIRECT — `inc/option-tree/includes/ot-functions-admin.php:1361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1361 +1361 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $message, home_url() ) )
       wp_redirect( esc_url_raw( add_query_arg( array( 'action' => 'import-data', 'message' => $message ), $_POST['_wp_http_referer'] ) ) );
```

### ⚫ OPEN_REDIRECT — `inc/option-tree/includes/ot-functions-admin.php:1429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -1429 +1429 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $message, home_url() ) )
       wp_redirect( esc_url_raw( add_query_arg( array( 'action' => 'import-layouts', 'message' => $message ), $_POST['_wp_http_referer'] ) ) );
```

### ⚫ OPEN_REDIRECT — `inc/option-tree/includes/ot-functions-admin.php:2060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-functions-admin.php
+++ b/inc/option-tree/includes/ot-functions-admin.php
@@ -2060 +2060 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $message, home_url() ) )
       wp_redirect( esc_url_raw( add_query_arg( array( 'action' => 'save-settings', 'message' => $message ), $_POST['_wp_http_referer'] ) ) );
```

### ⚫ XSS — `inc/option-tree/includes/ot-settings-api.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/option-tree/includes/ot-settings-api.php
+++ b/inc/option-tree/includes/ot-settings-api.php
@@ -360 +360 @@
+                // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<form method="post" action="' . esc_url( str_replace( '&settings-updated=true', '', $_SERVER["REQUEST_URI"] ) ) . '">';
```

### ⚫ PHP_OBJECT_INJECTION — `inc/cmb2/includes/CMB2_Options.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('cmb2'), not plugin-authored attack surface. axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `inc/cmb2/includes/types/CMB2_Type_Taxonomy_Base.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('cmb2'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portfolio-x
Version:         3.8.2
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 10
Root Cause:      $settings = isset( $_POST[$setting['id'] . '_settings_array'] ) ? unserialize( o
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
