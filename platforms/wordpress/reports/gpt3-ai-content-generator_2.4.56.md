# Vulnerability Scan Report — `gpt3-ai-content-generator` v2.4.56

- Generated: 2026-07-22 10:09:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2aba6aac26f5f2a1759267ca9583a205b9f5bf727fb6129529ee6ad7c0c2e59a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 7 |

## Findings (candidates / confirmed)

### 🟡 LFI — `classes/dashboard/class-aipkit_dashboard.php:199` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/class-aipkit_dashboard.php
+++ b/classes/dashboard/class-aipkit_dashboard.php
@@ -199 +199 @@
+// FIX: use an allowlist; validate_file($module_file) and restrict to a known base dir
 include $module_file;
```

### 🟢 LFI — `classes/content-writer/ajax/actions/class-aipkit-content-writer-parse-csv-action.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/classes/content-writer/ajax/actions/class-aipkit-content-writer-parse-csv-action.php
+++ b/classes/content-writer/ajax/actions/class-aipkit-content-writer-parse-csv-action.php
@@ -67 +67 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 if (($handle = fopen($csv_file_path, "r")) !== false) {
```

### 🟢 LFI — `classes/dashboard/ajax/class-aipkit-settings-ajax-handler.php:656` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/ajax/class-aipkit-settings-ajax-handler.php
+++ b/classes/dashboard/ajax/class-aipkit-settings-ajax-handler.php
@@ -656 +656 @@
+// FIX: use an allowlist; validate_file($raw_content) and restrict to a known base dir
 $raw_content = file_get_contents($tmp_path);
```

### 🟢 LFI — `classes/dashboard/ajax/openai/handler-files/ajax-upload-and-add-file-to-store-direct-openai.php:115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/ajax/openai/handler-files/ajax-upload-and-add-file-to-store-direct-openai.php
+++ b/classes/dashboard/ajax/openai/handler-files/ajax-upload-and-add-file-to-store-direct-openai.php
@@ -115 +115 @@
+// FIX: use an allowlist; validate_file($file_content_for_log) and restrict to a known base dir
 $file_content_for_log = file_get_contents($file['tmp_name']);
```

### 🟢 LFI — `classes/images/manager/utils/parse_edit_source_image_upload.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $files_data)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/images/manager/utils/parse_edit_source_image_upload.php
+++ b/classes/images/manager/utils/parse_edit_source_image_upload.php
@@ -105 +105 @@
+// FIX: use an allowlist; validate_file($binary) and restrict to a known base dir
 $binary = file_get_contents($tmp_name);
```

### 🟢 LFI — `classes/stt/class-aipkit-stt-manager.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/stt/class-aipkit-stt-manager.php
+++ b/classes/stt/class-aipkit-stt-manager.php
@@ -242 +242 @@
+// FIX: use an allowlist; validate_file($audio_data_binary) and restrict to a known base dir
 $audio_data_binary = file_get_contents($tmp_name);
```

### 🟢 XSS — `classes/woocommerce/class-aipkit-woocommerce-integration.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/woocommerce/class-aipkit-woocommerce-integration.php
+++ b/classes/woocommerce/class-aipkit-woocommerce-integration.php
@@ -284 +284 @@
+// FIX: esc_html( $is_token_package )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" id="aipkit_is_token_package" name="_aipkit_is_token_package" value="yes" ' . checked($is_token_package, 'yes', false) . ' />';
```

### 🟢 XSS — `classes/woocommerce/class-aipkit-woocommerce-integration.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/woocommerce/class-aipkit-woocommerce-integration.php
+++ b/classes/woocommerce/class-aipkit-woocommerce-integration.php
@@ -297 +297 @@
+// FIX: esc_html( $is_token_package )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="aipkit_tokens_amount_wrapper" style="display:' . ($is_token_package === 'yes' ? 'block' : 'none') . ';">';
```

---

```
======================================
Round Summary

Target:          gpt3-ai-content-generator
Version:         2.4.56
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      include $module_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
