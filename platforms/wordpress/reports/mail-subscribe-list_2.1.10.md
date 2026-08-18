# Vulnerability Scan Report — `mail-subscribe-list` v2.1.10

- Generated: 2026-08-18 02:25:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df10cc69a82f57b617d03d8acbd2e76c86a78354da2ae41babf5cebe6a53bdd5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 12 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `sml.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -151 +151 @@
+// FIX: esc_html( $sml_subscribe_widget_jsthanks )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo ($sml_subscribe_widget_jsthanks?'selected="selected"':''); ?> value="1">JavaScript Alert</option>
```

### 🟢 XSS — `sml.php:161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -161 +161 @@
+// FIX: esc_html( $sml_subscribe_widget_showname )   /* or esc_attr / wp_kses_post depending on context */
 Show Name Field <input class="sml_subscribe_widget_showname" name="sml_subscribe_widget_showname" type="checkbox"<?php echo $sml_subscribe_widget_showname?'checked="checked"':''; ?> />
```

### 🟢 XSS — `sml.php:186` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -186 +186 @@
+// FIX: esc_html( $sml_subscribe_widget_showsubmit )   /* or esc_attr / wp_kses_post depending on context */
 Show Submit Button <input class="sml_subscribe_widget_showsubmit" name="sml_subscribe_widget_showsubmit" type="checkbox"<?php echo $sml_subscribe_widget_showsubmit?'checked="checked"':''; ?> />
```

### 🔵 LFI — `index.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -42 +42 @@
+									// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 									$file = file_get_contents ($_FILES['file']['tmp_name']);
```

### 🔵 OPTIONS_WRITE — `sml.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -111 +111 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_title', sanitize_text_field($_POST['sml_subscribe_widget_title']));
```

### 🔵 OPTIONS_WRITE — `sml.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -112 +112 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_prepend', sanitize_text_field($_POST['sml_subscribe_widget_prepend']));
```

### 🔵 OPTIONS_WRITE — `sml.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -113 +113 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_jsthanks', sanitize_text_field($_POST['sml_subscribe_widget_jsthanks']));
```

### 🔵 OPTIONS_WRITE — `sml.php:114` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -114 +114 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_thankyou', sanitize_text_field($_POST['sml_subscribe_widget_thankyou']));
```

### 🔵 OPTIONS_WRITE — `sml.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -115 +115 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_showname', sanitize_text_field($_POST['sml_subscribe_widget_showname']));
```

### 🔵 OPTIONS_WRITE — `sml.php:116` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -116 +116 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_nametxt', sanitize_text_field($_POST['sml_subscribe_widget_nametxt']));
```

### 🔵 OPTIONS_WRITE — `sml.php:117` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -117 +117 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_nameholder', sanitize_text_field($_POST['sml_subscribe_widget_nameholder']));
```

### 🔵 OPTIONS_WRITE — `sml.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -118 +118 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_emailtxt', sanitize_text_field($_POST['sml_subscribe_widget_emailtxt']));
```

### 🔵 OPTIONS_WRITE — `sml.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -119 +119 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_emailholder', sanitize_text_field($_POST['sml_subscribe_widget_emailholder']));
```

### 🔵 OPTIONS_WRITE — `sml.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -120 +120 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_showsubmit', sanitize_text_field($_POST['sml_subscribe_widget_showsubmit']));
```

### 🔵 OPTIONS_WRITE — `sml.php:121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sml.php
+++ b/sml.php
@@ -121 +121 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sml_subscribe_widget_submittxt', sanitize_text_field($_POST['sml_subscribe_widget_submittxt']));
```

### 🔶 SQL_INJECTION — `sml.php:304` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `index.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -12 +12 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="post" action="?page=<?php echo esc_js(esc_html($_GET['page'])); ?>">
```

### ⚫ XSS — `index.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -122 +122 @@
+						// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="button" name="submit" type="submit" value="Remove Selected" /> <a class="button" href="?page=<?php echo esc_js(esc_html($_GET['page'])); ?>&export-csv<?php //echo plugins_url( 'export-csv.php', __FILE__ ); ?>">Export as CSV</a>
```

---

```
======================================
Round Summary

Target:          mail-subscribe-list
Version:         2.1.10
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      16  FalsePositives(x-verified): 2
Root Cause:      <option <?php echo ($sml_subscribe_widget_jsthanks?'selected="selected"':''); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
