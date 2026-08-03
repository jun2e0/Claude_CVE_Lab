# Vulnerability Scan Report — `htaccess-ip-blocker` v1.0

- Generated: 2026-08-03 10:38:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `94abb9b6ba73f411b894687ec5c59416729bf0f35626b933734e6724695f466a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 8 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `functions.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -99 +99 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('ipblock_enabled', (isset($_POST['_ipblock_enabled']) ? (int) $_POST['_ipblock_enabled'] : 0));
```

### 🟠 OPTIONS_WRITE — `functions.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -100 +100 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('ipblock_maxcount', (isset($_POST['_ipblock_maxcount']) ? (int) $_POST['_ipblock_maxcount'] : IPBLOCK_COUNT));
```

### 🟠 OPTIONS_WRITE — `functions.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -101 +101 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('ipblock_interval', (isset($_POST['_ipblock_interval']) ? (int) $_POST['_ipblock_interval'] : IPBLOCK_INTERVAL));
```

### 🟠 XSS — `functions.php:162` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -162 +162 @@
+                            // FIX: esc_html( $_ipblock_ips_str )   /* or esc_attr / wp_kses_post depending on context */
                             <textarea class="regular-text code" name="_ipblock_ips" id="_ipblock_ips"><?php echo $_ipblock_ips_str; ?></textarea>
```

### 🟢 DESERIALIZE — `functions.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -71 +71 @@
+// FIX: json_decode($lines) OR unserialize($lines, ['allowed_classes' => false])
 $lines = ($lines_str != '') ? unserialize($lines_str) : [];
```

### 🟢 OPTIONS_WRITE — `functions.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -81 +81 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ipblock_ips', serialize($lines));
```

### 🟢 OPTIONS_WRITE — `functions.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -112 +112 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ipblock_ips', serialize($_ipblock_ips_arr));
```

### 🟢 DESERIALIZE — `functions.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -118 +118 @@
+// FIX: json_decode($_ipblock_ips_arr) OR unserialize($_ipblock_ips_arr, ['allowed_classes' => false])
 $_ipblock_ips_arr = ($_ipblock_ips != '') ? unserialize($_ipblock_ips) : [];
```

### 🟢 XSS — `functions.php:132` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -132 +132 @@
+// FIX: esc_html( $_ipblock_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <input name="_ipblock_enabled" value="1" class="tog" type="radio"<?php echo ($_ipblock_enabled == '1') ? ' checked="checked"' : ''; ?> />
```

### 🟢 XSS — `functions.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -138 +138 @@
+// FIX: esc_html( $_ipblock_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <input name="_ipblock_enabled" value="0" class="tog" type="radio"<?php echo ($_ipblock_enabled == '0') ? ' checked="checked"' : ''; ?> />
```

### 🟢 XSS — `functions.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -148 +148 @@
+// FIX: esc_html( $_ipblock_maxcount )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" class="regular-text code" name="_ipblock_maxcount" id="_ipblock_maxcount" value="<?php echo $_ipblock_maxcount; ?>" />
```

### 🟢 XSS — `functions.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -154 +154 @@
+// FIX: esc_html( $_ipblock_interval )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" class="regular-text code" name="_ipblock_interval" id="_ipblock_interval" value="<?php echo $_ipblock_interval; ?>" />
```

---

```
======================================
Round Summary

Target:          htaccess-ip-blocker
Version:         1.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      update_option('ipblock_enabled', (isset($_POST['_ipblock_enabled']) ? (int) $_PO
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
