# Vulnerability Scan Report — `ai-flash-tune` v1.0.3

- Generated: 2026-08-24 08:05:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf258f61d2549da8d79ac1140a414f5bd607a2bb81c53ed4d694aff5498e1ffa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 7 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/AIFLT_Funnel_Analyzer_Logic.php:1495` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Funnel_Analyzer_Logic.php
+++ b/includes/AIFLT_Funnel_Analyzer_Logic.php
@@ -1495 +1495 @@
+            // FIX: strip CR/LF and sanitize before header( $session_id )
             setcookie('aiflt_session_id', $session_id, $options);
```

### 🟢 PLUGIN_INSTALL — `includes/AIFLT_License_Manager.php:381` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -381 +381 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = activate_plugin($plugin_file);
```

### 🟢 PLUGIN_INSTALL — `includes/AIFLT_License_Manager.php:467` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -467 +467 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = $upgrader->install($package, ['overwrite_package' => true]);
```

### 🟢 PATH_TRAVERSAL — `includes/AIFLT_License_Manager.php:470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -470 +470 @@
+// FIX: sanitize_file_name( basename( $package ) ) + base-dir containment check
 @unlink($package);
```

### 🟢 FILE_DELETE — `includes/AIFLT_License_Manager.php:470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -470 +470 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($package);
```

### 🟢 PLUGIN_INSTALL — `includes/AIFLT_License_Manager.php:490` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -490 +490 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate_result = activate_plugin($plugin_file);
```

### 🟢 PLUGIN_INSTALL — `includes/AIFLT_License_Manager.php:533` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -533 +533 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = $upgrader->install($package);
```

### 🟢 PLUGIN_INSTALL — `includes/AIFLT_License_Manager.php:553` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -553 +553 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate_result = activate_plugin($plugin_file);
```

### 🟢 PATH_TRAVERSAL — `includes/AIFLT_License_Manager.php:1248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $addon_slug/$current_version/$target_version)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_License_Manager.php
+++ b/includes/AIFLT_License_Manager.php
@@ -1248 +1248 @@
+// FIX: sanitize_file_name( basename( $tmp ) ) + base-dir containment check
 file_put_contents($tmp, $body);
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -25 +25 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_ai_external_consent', $external_consent);
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -26 +26 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_ai_aggregate_only', isset($_POST['aiflt_ai_aggregate_only']) ? '1' : '0');
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -30 +30 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_ai_api_key', isset($_POST['aiflt_ai_api_key']) ? sanitize_text_field(wp_unslash($_POST['aiflt_ai_api_key'])) : '');
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -31 +31 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_zywrap_api_key', isset($_POST['aiflt_zywrap_api_key']) ? sanitize_text_field(wp_unslash($_POST['aiflt_zywrap_api_key'])) : '');
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -54 +54 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_delete_data_on_uninstall', isset($_POST['aiflt_delete_data_on_uninstall']) ? '1' : '0');
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -55 +55 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_anonymize_ip', isset($_POST['aiflt_anonymize_ip']) ? '1' : '0');
```

### 🔵 OPTIONS_WRITE — `includes/AIFLT_Settings_Logic.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/AIFLT_Settings_Logic.php
+++ b/includes/AIFLT_Settings_Logic.php
@@ -56 +56 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aiflt_enable_tracking', isset($_POST['aiflt_enable_tracking']) ? '1' : '0');
```

### 🔶 FILE_UPLOAD — `includes/AIFLT_License_Manager.php:1188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in request_addon_package (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/growth-tools.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/growth-tools.php
+++ b/includes/admin/growth-tools.php
@@ -32 +32 @@
+        // FIX: esc_html( $_GET['aiflt_saved'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (isset($_GET['aiflt_saved'])) : ?><div class="notice notice-success"><p><?php echo esc_html__('Agency & Growth Toolkit settings saved.', 'ai-flash-tune'); ?></p></div><?php endif; ?>
```

### ⚫ XSS — `includes/admin/growth-tools.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/growth-tools.php
+++ b/includes/admin/growth-tools.php
@@ -33 +33 @@
+        // FIX: esc_html( $_GET['aiflt_ab_generated'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (isset($_GET['aiflt_ab_generated'])) : ?><div class="notice notice-success"><p><?php echo esc_html__('A/B test ideas generated.', 'ai-flash-tune'); ?></p></div><?php endif; ?>
```

### ⚫ XSS — `includes/admin/growth-tools.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/growth-tools.php
+++ b/includes/admin/growth-tools.php
@@ -34 +34 @@
+        // FIX: esc_html( $_GET['aiflt_rollback'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (isset($_GET['aiflt_rollback'])) : ?><div class="notice notice-success"><p><?php echo esc_html__('Rollback request completed. Review the safe change log for status.', 'ai-flash-tune'); ?></p></div><?php endif; ?>
```

### ⚫ XSS — `includes/admin/growth-tools.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/growth-tools.php
+++ b/includes/admin/growth-tools.php
@@ -35 +35 @@
+        // FIX: esc_html( $_GET['aiflt_revision_restored'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (isset($_GET['aiflt_revision_restored'])) : ?><div class="notice notice-success"><p><?php echo esc_html__('Product copy revision restored.', 'ai-flash-tune'); ?></p></div><?php endif; ?>
```

### ⚫ XSS — `includes/admin/growth-tools.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/growth-tools.php
+++ b/includes/admin/growth-tools.php
@@ -36 +36 @@
+        // FIX: esc_html( $_GET['aiflt_email_test'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php if (isset($_GET['aiflt_email_test'])) : ?><div class="notice <?php echo $_GET['aiflt_email_test'] === 'sent' ? 'notice-success' : 'notice-error'; ?>"><p><?php echo $_GET['aiflt_email_test'] === 'sent' ? esc_html__('Test weekly summary email sent.', 'ai-flash-tune') : esc_html__('Test email could not be sent. Check WordPress mail/SMTP.', 'ai-flash-tune'); ?></p></div><?php endif; ?>
```

---

```
======================================
Round Summary

Target:          ai-flash-tune
Version:         1.0.3
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 5
Root Cause:      setcookie('aiflt_session_id', $session_id, $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
