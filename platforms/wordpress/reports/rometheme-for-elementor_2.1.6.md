# Vulnerability Scan Report — `rometheme-for-elementor` v2.1.6

- Generated: 2026-09-03 09:57:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `010f709e70820a7584e5b09232d712927c9ac966cfdc28f7b295ba2f8a4e86f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `Inc/Core/PluginApi.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/Inc/Core/PluginApi.php
+++ b/Inc/Core/PluginApi.php
@@ -95 +95 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 require_once $file;
```

### 🟠 LFI — `Inc/Modules/Helper/EditorCanvas.php:120` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Helper/EditorCanvas.php
+++ b/Inc/Modules/Helper/EditorCanvas.php
@@ -120 +120 @@
+// FIX: use an allowlist; validate_file($manifest) and restrict to a known base dir
 $manifest = json_decode(file_get_contents($rtmTemplateDir . '/' . $hashId . '/manifest.json'), true);
```

### 🟡 SSRF — `Inc/Modules/Helper/EditorCanvas.php:240` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Helper/EditorCanvas.php
+++ b/Inc/Modules/Helper/EditorCanvas.php
@@ -240 +240 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 LFI — `Inc/Modules/Templatekits/TemplatekitAPI.php:50` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -50 +50 @@
+// FIX: use an allowlist; validate_file($view) and restrict to a known base dir
 require_once RTM_KIT_DIR . 'views/' . $view . '_templates.php';
```

### 🟡 LFI — `views/installed_templates.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/installed_templates.php
+++ b/views/installed_templates.php
@@ -17 +17 @@
+// FIX: use an allowlist; validate_file($manifest) and restrict to a known base dir
 $manifest = json_decode(file_get_contents($rtmTemplateDir . '/' . $hashId . '/manifest.json'));
```

### 🟢 OPTIONS_WRITE — `Inc/Core/PluginApi.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/Inc/Core/PluginApi.php
+++ b/Inc/Core/PluginApi.php
@@ -114 +114 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $update = update_option('elementor_active_kit', $idKit);
```

### 🟢 PLUGIN_INSTALL — `Inc/Modules/Themebuilder/ThemebuilderAPI.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Themebuilder/ThemebuilderAPI.php
+++ b/Inc/Modules/Themebuilder/ThemebuilderAPI.php
@@ -173 +173 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = $upgrader->install($plugin_download_url);
```

### 🔵 LFI — `Inc/Modules/Templatekits/TemplatekitAPI.php:559` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -559 +559 @@
+                // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
                 $json_data = file_get_contents($fullPath);
```

### 🔵 PLUGIN_INSTALL — `Inc/Modules/Themebuilder/ThemebuilderAPI.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Themebuilder/ThemebuilderAPI.php
+++ b/Inc/Modules/Themebuilder/ThemebuilderAPI.php
@@ -165 +165 @@
+            // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
             activate_plugin($plugin);
```

### 🔵 PLUGIN_INSTALL — `Inc/Modules/Themebuilder/ThemebuilderAPI.php:178` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Themebuilder/ThemebuilderAPI.php
+++ b/Inc/Modules/Themebuilder/ThemebuilderAPI.php
@@ -178 +178 @@
+            // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
             $activate_result = activate_plugin($plugin);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Inc/Modules/SetupWizard/SetupWizardApi.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtm_wizard_finish`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtm_wizard_finish() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tab-footer.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=rometheme_template_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tab-header.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=rometheme_template_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tab-single_post.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=rometheme_template_active)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `tools/generate-wpml-config.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:tools\generate-wpml-config.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Inc/Modules/Templatekits/TemplatekitAPI.php:860` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler send_themeforest_stats is [PUBLIC | HIGH+SENSITIVE] with guard=rtmkit_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Inc/Modules/SetupWizard/SetupWizardApi.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler plugin_status_check is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=rtmkit_wizard_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `Inc/Modules/SetupWizard/SetupWizardApi.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/SetupWizard/SetupWizardApi.php
+++ b/Inc/Modules/SetupWizard/SetupWizardApi.php
@@ -100 +100 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_post($url);
```

### ⚫ LFI — `Inc/Modules/Storage.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Storage.php
+++ b/Inc/Modules/Storage.php
@@ -121 +121 @@
+        // FIX: use an allowlist; validate_file($rawInput) and restrict to a known base dir
         $rawInput = file_get_contents('php://input');
```

### ⚫ FILE_UPLOAD — `Inc/Modules/Templatekits/TemplatekitAPI.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -473 +473 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (! move_uploaded_file($file['tmp_name'], $tmp_zip_path)) {
```

### ⚫ PATH_TRAVERSAL — `Inc/Modules/Templatekits/TemplatekitAPI.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -588 +588 @@
+                // FIX: sanitize_file_name( basename( $temp_template ) ) + base-dir containment check
                 file_put_contents($temp_template, json_encode($json_data));
```

### ⚫ LFI — `Inc/Modules/Widgets/WidgetStorage.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Widgets/WidgetStorage.php
+++ b/Inc/Modules/Widgets/WidgetStorage.php
@@ -349 +349 @@
+        // FIX: use an allowlist; validate_file($rawInput) and restrict to a known base dir
         $rawInput = file_get_contents('php://input');
```

### ⚫ XSS — `Inc/Modules/Themebuilder/ThemebuilderModule.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Themebuilder/ThemebuilderModule.php
+++ b/Inc/Modules/Themebuilder/ThemebuilderModule.php
@@ -80 +80 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

---

```
======================================
Round Summary

Target:          rometheme-for-elementor
Version:         2.1.6
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 6
Root Cause:      require_once $file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
