# Vulnerability Scan Report — `random-banner` v4.2.12

- Generated: 2026-09-13 23:35:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d894f6056b14ebe205ab2d33d0de3e9194ce6324120c76bcd2e08ee8082b654c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 8 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `include/controller/populate-content.php:191` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/include/controller/populate-content.php
+++ b/include/controller/populate-content.php
@@ -191 +191 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = maybe_unserialize( get_option( 'bc_rb_setting_options' ) );
```

### 🟢 OPTIONS_WRITE — `include/controller/save-update-delete.php:82` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $post)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include/controller/save-update-delete.php
+++ b/include/controller/save-update-delete.php
@@ -82 +82 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'bc_rb_setting_options', maybe_serialize( bc_rb_sanitize_text_field( $value ) ) );
```

### 🟢 OPTIONS_WRITE — `include/function/function.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $request)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include/function/function.php
+++ b/include/function/function.php
@@ -91 +91 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'bc_rb_payment_info', bc_rb_sanitize_text_field( $request['tid'] ) );
```

### 🔶 XSS — `include/view/admin-setting.php:231` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bc_rb_insert_short_code_values)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/view/admin-setting.php:240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bc_rb_insert_short_code_values)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/view/admin-setting.php:270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bc_rb_insert_short_code_values)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/view/admin-setting.php:274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bc_rb_insert_short_code_values)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `include/ajax/request.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bc_rb_save_banner is [NO-GUARD | HIGH] with guard=wp_ajax_bc_rb_save_banner and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `include/ajax/request.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bc_rb_delete_banner is [NO-GUARD | HIGH] with guard=wp_ajax_bc_rb_delete_banner and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `include/ajax/request.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bc_rb_delete_category is [NO-GUARD | HIGH] with guard=wp_ajax_bc_rb_delete_category and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `include/ajax/request.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bc_delete_dbs is [NO-GUARD | HIGH] with guard=wp_ajax_bc_delete_dbs and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          random-banner
Version:         4.2.12
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $options = maybe_unserialize( get_option( 'bc_rb_setting_options' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
