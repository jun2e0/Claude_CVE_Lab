# Vulnerability Scan Report — `manage-notification-emails` v1.8.6

- Generated: 2026-07-28 01:02:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c5f58a866b22621fc207e91259fd29324941699a9fc884f04911c8ee63ea5ccb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `modules/export-settings.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/export-settings.php
+++ b/modules/export-settings.php
@@ -123 +123 @@
+					// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 					$json = file_get_contents( $file['tmp_name'] );
```

### 🟢 XSS — `modules/custom-recipients.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $famne_options)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/custom-recipients.php
+++ b/modules/custom-recipients.php
@@ -46 +46 @@
+// FIX: esc_html( $famne_options['custom_admin_recipients'] )   /* or esc_attr / wp_kses_post depending on context */
 <label class="switch"><div class="slider round <?php echo ( ! empty( $famne_options['custom_admin_recipients'] ) ? 'active' : '' ); ?>"><span class="on">ON</span><span class="off">OFF</span></div></label>
```

### 🟢 XSS — `modules/settings-page/formfields.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/formfields.php
+++ b/modules/settings-page/formfields.php
@@ -57 +57 @@
+// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 print '<div class="option-container ' . ( $checked ? 'active' : '' ) . '">';
```

### 🟢 XSS — `modules/settings-page/formfields.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/modules/settings-page/formfields.php
+++ b/modules/settings-page/formfields.php
@@ -80 +80 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 print '<div class="text-container ' . ( ! empty( $value ) ? 'active' : '' ) . '">';
```

### 🟢 XSS — `modules/user-email-changed.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $famne_options)]: taint reaches echo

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
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $json = file_get_contents( $file['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
