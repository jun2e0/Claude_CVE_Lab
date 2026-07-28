# Vulnerability Scan Report — `rometheme-for-elementor` v2.1.2

- Generated: 2026-07-28 14:31:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4b0523b685c71a757ab94e82c749abc2c655282cf4be76ef32853b3796552213`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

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

### 🟡 LFI — `Inc/Modules/Templatekits/TemplatekitAPI.php:46` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -46 +46 @@
+// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 require_once RTM_KIT_DIR . 'views/' . $template . '_templates.php';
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

### 🔵 LFI — `Inc/Modules/Templatekits/TemplatekitAPI.php:551` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -551 +551 @@
+                // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
                 $json_data = file_get_contents($fullPath);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Inc/Modules/SetupWizard/SetupWizardApi.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtm_wizard_finish`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtm_wizard_finish() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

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

### ⚫ DESERIALIZE — `Inc/Extensions/RkitDuplicator.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Extensions/RkitDuplicator.php
+++ b/Inc/Extensions/RkitDuplicator.php
@@ -79 +79 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $meta_key, maybe_unserialize($meta_value));
```

### ⚫ LFI — `Inc/Modules/Storage.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Storage.php
+++ b/Inc/Modules/Storage.php
@@ -110 +110 @@
+        // FIX: use an allowlist; validate_file($rawInput) and restrict to a known base dir
         $rawInput = file_get_contents('php://input');
```

### ⚫ FILE_UPLOAD — `Inc/Modules/Templatekits/TemplatekitAPI.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -465 +465 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (! move_uploaded_file($file['tmp_name'], $tmp_zip_path)) {
```

### ⚫ PATH_TRAVERSAL — `Inc/Modules/Templatekits/TemplatekitAPI.php:580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Templatekits/TemplatekitAPI.php
+++ b/Inc/Modules/Templatekits/TemplatekitAPI.php
@@ -580 +580 @@
+                // FIX: sanitize_file_name( basename( $temp_template ) ) + base-dir containment check
                 file_put_contents($temp_template, json_encode($json_data));
```

### ⚫ LFI — `Inc/Modules/Widgets/WidgetStorage.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Modules/Widgets/WidgetStorage.php
+++ b/Inc/Modules/Widgets/WidgetStorage.php
@@ -285 +285 @@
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
Version:         2.1.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 7
Root Cause:      require_once $file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
