# Vulnerability Scan Report — `codebard-help-desk` v1.1.2

- Generated: 2026-08-27 11:12:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e7cd00b4bc8f0076502fdb9f5ccde89ef825334fba2a8bddb876f63b26276028`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `index.php:732` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -732 +732 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="?page=settings_'.$this->internal['id'].'&'.$this->internal['prefix'].'tab='.$top_tab.'-'.$key.'">'.$this->lang['admin_tab_'.$top_tab.'_'.$key].'</a>';
```

### 🟠 XSS — `index.php:757` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -757 +757 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="?page=settings_'.$this->internal['id'].'&'.$this->internal['prefix'].'tab='.$top_tab.'-'.$second_level.'-'.$key.'">'.$this->lang['admin_tab_'.$top_tab.'_'.$second_level.'_'.$key].'</a>';
```

### 🟠 XSS — `index.php:832` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -832 +832 @@
+// FIX: esc_html( $admin_settings_page_header )   /* or esc_attr / wp_kses_post depending on context */
 echo $admin_settings_page_header;
```

### 🟠 XSS — `index.php:839` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -839 +839 @@
+// FIX: esc_html( $admin_settings_page_footer )   /* or esc_attr / wp_kses_post depending on context */
 echo $admin_settings_page_footer;
```

### 🟠 XSS — `plugin/includes/setting_sections/departments.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/plugin/includes/setting_sections/departments.php
+++ b/plugin/includes/setting_sections/departments.php
@@ -27 +27 @@
+// FIX: esc_html( $department_name )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="text" style="width : 350px;" name="department_name" value="'.$department_name.'">';
```

### 🟠 XSS — `plugin/includes/setting_sections/departments.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/plugin/includes/setting_sections/departments.php
+++ b/plugin/includes/setting_sections/departments.php
@@ -44 +44 @@
+// FIX: esc_html( $department_description )   /* or esc_attr / wp_kses_post depending on context */
 echo '<textarea name="department_description" style="width : 350px;">'.$department_description.'</textarea>';
```

### 🟠 XSS — `plugin/includes/setting_sections/departments.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/plugin/includes/setting_sections/departments.php
+++ b/plugin/includes/setting_sections/departments.php
@@ -63 +63 @@
+// FIX: esc_html( $department )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="department" value="'.$department.'">';
```

### 🟠 LFI — `plugin/plugin.php:3979` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/plugin/plugin.php
+++ b/plugin/plugin.php
@@ -3979 +3979 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 readfile( $file );
```

### 🟠 FILE_UPLOAD — `plugin/plugin.php:4060` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/plugin/plugin.php
+++ b/plugin/plugin.php
@@ -4060 +4060 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$move_file = move_uploaded_file($_FILES[$this->internal['prefix'].'ticket_attachment']['tmp_name'], $this->internal['attachments_dir'].$attachment_new_name);
```

### 🟢 XSS — `index.php:713` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -713 +713 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a class="nav-tab'.$class.'" href="?page=settings_'.$this->internal['id'].'&'.$this->internal['prefix'].'tab='.$key.'">'.$this->lang['admin_tab_'.$key].'</a>';
```

### 🟢 LFI — `index.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -814 +814 @@
+// FIX: use an allowlist; validate_file($admin_settings_page_header) and restrict to a known base dir
 $admin_settings_page_header = file_get_contents($this->internal['plugin_path'].'plugin/includes/setting_sections/admin_settings_page_header.php');
```

### 🟢 LFI — `index.php:824` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -824 +824 @@
+// FIX: use an allowlist; validate_file($admin_settings_page_footer) and restrict to a known base dir
 $admin_settings_page_footer = file_get_contents($this->internal['plugin_path'].'plugin/includes/setting_sections/admin_settings_page_footer.php');
```

### 🟢 LFI — `index.php:845` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -845 +845 @@
+// FIX: use an allowlist; validate_file($admin_settings_form_header) and restrict to a known base dir
 $admin_settings_form_header = file_get_contents($this->internal['plugin_path'].'plugin/includes/setting_sections/admin_settings_form_header.php');
```

### 🟢 LFI — `index.php:871` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -871 +871 @@
+// FIX: use an allowlist; validate_file($admin_settings_form_footer) and restrict to a known base dir
 $admin_settings_form_footer = file_get_contents($this->internal['plugin_path'].'plugin/includes/setting_sections/admin_settings_form_footer.php');
```

### 🟢 HEADER_INJECTION — `plugin/plugin.php:3975` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/plugin/plugin.php
+++ b/plugin/plugin.php
@@ -3975 +3975 @@
+// FIX: strip CR/LF and sanitize before header( $mimetype )
 header( 'Content-Type: ' . $mimetype ); // always send this
```

### 🔵 OPTIONS_WRITE — `index.php:2159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -2159 +2159 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$updated = update_option($this->internal['prefix'].'lang_'.$request[$this->internal['prefix'].'lang'].'_custom' ,$updated_lang);
```

### ⚪ LFI — `index.php:779` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -779 +779 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			require_once($this->internal['plugin_path'].'plugin/includes/setting_sections/'.$tab.'.php');
```

### ⚪ PATH_TRAVERSAL — `plugin/plugin.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin/plugin.php
+++ b/plugin/plugin.php
@@ -226 +226 @@
+							// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 							unlink($this->internal['attachments_dir'].$attachment['attachment_content']);
```

### ⚪ FILE_DELETE — `plugin/plugin.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugin/plugin.php
+++ b/plugin/plugin.php
@@ -226 +226 @@
+							// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 							unlink($this->internal['attachments_dir'].$attachment['attachment_content']);
```

### 🔶 FILE_UPLOAD — `plugin/plugin.php:4024` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_attachment_p (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `index.php:1091` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1091 +1091 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          codebard-help-desk
Version:         1.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 1
Root Cause:      echo '<a href="?page=settings_'.$this->internal['id'].'&'.$this->internal['prefi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
