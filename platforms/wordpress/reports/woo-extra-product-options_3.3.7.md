# Vulnerability Scan Report — `woo-extra-product-options` v3.3.7

- Generated: 2026-07-27 04:37:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e3e40a3b6a687d8ac1c1615da5b3ecaf1e1e666270776b8d4bb164a99cf894f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/utils/class-thwepof-utils.php:422` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $array)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/utils/class-thwepof-utils.php
+++ b/includes/utils/class-thwepof-utils.php
@@ -422 +422 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $cmp_function ) + allowlist
 if(call_user_func_array($cmp_function, array(end($array1), reset($array2))) < 1) {
```

### 🟢 RCE — `includes/utils/class-thwepof-utils.php:431` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $array)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/utils/class-thwepof-utils.php
+++ b/includes/utils/class-thwepof-utils.php
@@ -431 +431 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $cmp_function ) + allowlist
 if(call_user_func_array($cmp_function, array(current($array1), current($array2))) < 1) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-thwepof.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwepo_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwepo_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-thwepof.php:1007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-thwepof.php
+++ b/includes/class-thwepof.php
@@ -1007 +1007 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

### ⚫ XSS — `admin/class-thwepof-admin-settings-general.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwepof-admin-settings-general.php
+++ b/admin/class-thwepof-admin-settings-general.php
@@ -152 +152 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			<li><a href="<?php echo esc_url($url); ?>" class="<?php echo esc_attr($s_class); ?>"><?php echo esc_html(sanitize_text_field($section->get_property('title'))); ?></a></li>
```

### ⚫ XSS — `admin/class-thwepof-admin-settings-general.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwepof-admin-settings-general.php
+++ b/admin/class-thwepof-admin-settings-general.php
@@ -290 +290 @@
+								// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 								<td class="td_validate"><?php echo esc_html($field->get_property('validator')); ?></td>
```

---

```
======================================
Round Summary

Target:          woo-extra-product-options
Version:         3.3.7
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      if(call_user_func_array($cmp_function, array(end($array1), reset($array2))) < 1)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
