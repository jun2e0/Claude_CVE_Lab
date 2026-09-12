# Vulnerability Scan Report — `cf7-insightly` v1.1.6

- Generated: 2026-09-12 09:15:09Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `379f08bad776df484e72772237a50ea01e6a144e765e40d803352e89781ee349`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/plugin-pages.php:912` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -912 +912 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $tabs[$tab] ) + allowlist
 call_user_func($tabs[$tab]['function']);
```

### 🔵 OPTIONS_WRITE — `includes/plugin-pages.php:1518` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -1518 +1518 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option($this->type.'_settings',$meta);
```

### 🔵 XSS — `includes/plugin-pages.php:1545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -1545 +1545 @@
-  if(!empty($_POST["save"])){ //var_dump($_REQUEST); die(); 
+  // FIX: esc_html( $_POST["save"] )   /* or esc_attr / wp_kses_post depending on context */
+  if(!empty($_POST["save"])){ //var_dump($_REQUEST); die();
```

## Cross-verified false positives

### ⚫ XSS — `templates/crm-entry-box.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/crm-entry-box.php
+++ b/templates/crm-entry-box.php
@@ -13 +13 @@
+  // FIX: esc_html( $_REQUEST['vx_debug'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="vx_debug" value="<?php echo esc_attr($_REQUEST['vx_debug']) ?>">
```

### ⚫ XSS — `templates/logs.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/logs.php
+++ b/templates/logs.php
@@ -229 +229 @@
+    // FIX: esc_html( $_REQUEST['entry_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="entry_id" value="<?php echo esc_attr($_REQUEST['entry_id']) ?>" />
```

### ⚫ XSS — `templates/logs.php:272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/logs.php
+++ b/templates/logs.php
@@ -272 +272 @@
+  // FIX: esc_html( $_REQUEST['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" name="start_date" placeholder="<?php esc_html_e('From Date','contact-form-insightly-crm') ?>" value="<?php if(isset($_REQUEST['start_date'])){echo esc_attr($_REQUEST['start_date']);}?>" class="vxc_date crm_input_inline" style="width: 100px">
```

### ⚫ XSS — `templates/logs.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/logs.php
+++ b/templates/logs.php
@@ -273 +273 @@
+  // FIX: esc_html( $_REQUEST['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" class="vxc_date crm_input_inline" value="<?php if(isset($_REQUEST['end_date'])){echo esc_attr($_REQUEST['end_date']);}?>" placeholder="<?php esc_html_e('To Date','contact-form-insightly-crm') ?>" name="end_date"  style="width: 100px">
```

---

```
======================================
Round Summary

Target:          cf7-insightly
Version:         1.1.6
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      call_user_func($tabs[$tab]['function']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
