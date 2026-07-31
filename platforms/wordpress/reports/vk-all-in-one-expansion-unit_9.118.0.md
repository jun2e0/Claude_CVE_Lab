# Vulnerability Scan Report — `vk-all-in-one-expansion-unit` v9.118.0

- Generated: 2026-07-31 04:05:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7248e33985cfedd49ea3ca8f08da8861bd7800cf81e663d2ed5e7526ff76fc02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `admin/admin-main-setting-page.php:126` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $_post)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/admin-main-setting-page.php
+++ b/admin/admin-main-setting-page.php
@@ -126 +126 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $option ) + allowlist
 $option = call_user_func_array( $veu_option['callback'], array( $before ) );
```

### 🟢 OPTIONS_WRITE — `admin/admin-main-setting-page.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $_post)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/admin-main-setting-page.php
+++ b/admin/admin-main-setting-page.php
@@ -129 +129 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $veu_option['option_name'], $option );
```

### 🟢 XSS — `inc/article-structure-data/class-vk-article-structure-data.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/article-structure-data/class-vk-article-structure-data.php
+++ b/inc/article-structure-data/class-vk-article-structure-data.php
@@ -42 +42 @@
+// FIX: esc_html( $author_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value='organization' <?php echo ( ( $author_type == 'organization' ) ) ? 'selected' : ''; ?>>
```

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -205 +205 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 									$data = call_user_func( $escape, $data );
```

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -209 +209 @@
+								// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 								$data = call_user_func( $custom_field_options['escape_type'], $_POST[ $custom_field_name ] );
```

### 🔵 OPTIONS_WRITE — `inc/css-customize/css-customize.php:123` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/css-customize/css-customize.php
+++ b/inc/css-customize/css-customize.php
@@ -123 +123 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			if ( update_option( 'vkExUnit_css_customize', $cleanCSS ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `inc/css-customize/css-customize-edit.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/css-customize/css-customize-edit.php
+++ b/inc/css-customize/css-customize-edit.php
@@ -9 +9 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form action="<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>" method="post" id="template">
```

---

```
======================================
Round Summary

Target:          vk-all-in-one-expansion-unit
Version:         9.118.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $option = call_user_func_array( $veu_option['callback'], array( $before ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
