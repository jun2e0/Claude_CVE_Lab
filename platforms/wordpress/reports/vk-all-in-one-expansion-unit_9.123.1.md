# Vulnerability Scan Report — `vk-all-in-one-expansion-unit` v9.123.1

- Generated: 2026-09-15 22:50:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `899013a2869a764cf3130070ba64f2e8728239bc401fa383a2e59670e1a8fc77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `admin/admin-main-setting-page.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $_post)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/admin-main-setting-page.php
+++ b/admin/admin-main-setting-page.php
@@ -131 +131 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $option ) + allowlist
 $option = call_user_func_array( $veu_option['callback'], array( $before ) );
```

### 🟢 OPTIONS_WRITE — `admin/admin-main-setting-page.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $_post)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/admin-main-setting-page.php
+++ b/admin/admin-main-setting-page.php
@@ -136 +136 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $veu_option['option_name'], $option );
```

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -317 +317 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 									$data = call_user_func( $escape, $data );
```

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:323` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -323 +323 @@
+								// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 								$data = call_user_func( $custom_field_options['escape_type'], wp_unslash( $_POST[ $custom_field_name ] ) );
```

### 🔵 OPTIONS_WRITE — `inc/css-customize/css-customize.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/css-customize/css-customize.php
+++ b/inc/css-customize/css-customize.php
@@ -128 +128 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			if ( update_option( 'vkExUnit_css_customize', $cleanCSS ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `inc/css-customize/css-customize-edit.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/css-customize/css-customize-edit.php
+++ b/inc/css-customize/css-customize-edit.php
@@ -15 +15 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form action="<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>" method="post" id="template">
```

---

```
======================================
Round Summary

Target:          vk-all-in-one-expansion-unit
Version:         9.123.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $option = call_user_func_array( $veu_option['callback'], array( $before ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
