# Vulnerability Scan Report — `manage-notification-emails` v1.8.6

- Generated: 2026-07-31 04:02:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c5f58a866b22621fc207e91259fd29324941699a9fc884f04911c8ee63ea5ccb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $options)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -145 +145 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( $name, $options );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:149` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $options)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -149 +149 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( $name, $options );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -196 +196 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( 'registrationnotification', ! empty( $options['wp_new_user_notification_to_admin'] ) ? 'yes' : 'no' );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -205 +205 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 self::update_option( 'famne_options', $options );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -216 +216 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 self::update_option( 'famne_options', $options );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -226 +226 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 self::update_option( 'famne_options', $options );
```

### 🟢 OPTIONS_WRITE — `core/class.FAMNE.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/class.FAMNE.php
+++ b/core/class.FAMNE.php
@@ -236 +236 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 self::update_option( 'famne_options', $options );
```

### 🔵 OPTIONS_WRITE — `modules/settings-page/class.FAMNESettingsPage.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/class.FAMNESettingsPage.php
+++ b/modules/settings-page/class.FAMNESettingsPage.php
@@ -234 +234 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				FAMNE::update_option( 'famne_network_managed', $network_managed );
```

### 🔵 OPTIONS_WRITE — `modules/settings-page/class.FAMNESettingsPage.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/class.FAMNESettingsPage.php
+++ b/modules/settings-page/class.FAMNESettingsPage.php
@@ -252 +252 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					FAMNE::update_option( 'famne_options', $options );
```

## Cross-verified false positives

### ⚫ LFI — `modules/export-settings.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/export-settings.php
+++ b/modules/export-settings.php
@@ -123 +123 @@
+					// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 					$json = file_get_contents( $file['tmp_name'] );
```

### ⚫ XSS — `modules/custom-recipients.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $famne_options)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/custom-recipients.php
+++ b/modules/custom-recipients.php
@@ -46 +46 @@
+// FIX: esc_html( $famne_options['custom_admin_recipients'] )   /* or esc_attr / wp_kses_post depending on context */
 <label class="switch"><div class="slider round <?php echo ( ! empty( $famne_options['custom_admin_recipients'] ) ? 'active' : '' ); ?>"><span class="on">ON</span><span class="off">OFF</span></div></label>
```

### ⚫ XSS — `modules/settings-page/formfields.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/formfields.php
+++ b/modules/settings-page/formfields.php
@@ -57 +57 @@
+// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 print '<div class="option-container ' . ( $checked ? 'active' : '' ) . '">';
```

### ⚫ XSS — `modules/settings-page/formfields.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/formfields.php
+++ b/modules/settings-page/formfields.php
@@ -80 +80 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 print '<div class="text-container ' . ( ! empty( $value ) ? 'active' : '' ) . '">';
```

### ⚫ XSS — `modules/user-email-changed.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $famne_options)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/user-email-changed.php
+++ b/modules/user-email-changed.php
@@ -52 +52 @@
+// FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
 <label class="switch"><div class="slider round <?php echo ( $active ? 'active' : '' ); ?>"><span class="on">ON</span><span class="off">OFF</span></div></label>
```

---

```
======================================
Round Summary

Target:          manage-notification-emails
Version:         1.8.6
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 5
Root Cause:      return update_site_option( $name, $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
