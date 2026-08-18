# Vulnerability Scan Report — `import-external-attachments` v1.5.12

- Generated: 2026-08-18 05:25:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d3935363e8fec3ca20201a2cfb6c08e9fccab6dbcf8d3350b399b190ef8ee439`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `import-external-attachments.php:438` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/import-external-attachments.php
+++ b/import-external-attachments.php
@@ -438 +438 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('external_image_whichimgs',   esc_html( $_POST['external_image_whichimgs'] ) );
```

### 🟠 OPTIONS_WRITE — `import-external-attachments.php:439` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/import-external-attachments.php
+++ b/import-external-attachments.php
@@ -439 +439 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('external_image_excludes',   	esc_html( $_POST['external_image_excludes'] ) );
```

### 🟢 XSS — `import-external-attachments.php:453` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/import-external-attachments.php
+++ b/import-external-attachments.php
@@ -453 +453 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input id="myradio1" type="radio" name="external_image_whichimgs" value="all" <?php echo (get_option('external_image_whichimgs')!='exclude'?'checked="checked"':''); ?> /> All attachments
```

### 🟢 XSS — `import-external-attachments.php:458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/import-external-attachments.php
+++ b/import-external-attachments.php
@@ -458 +458 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input id="myradio2" type="radio" name="external_image_whichimgs" value="exclude" <?php echo (get_option('external_image_whichimgs')=='exclude'?'checked="checked"':''); ?> /> Exclude by domain
```

### 🟢 XSS — `import-external-attachments.php:463` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/import-external-attachments.php
+++ b/import-external-attachments.php
@@ -463 +463 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <p><textarea style="height:90px; width: 294px;"id="external_image_excludes" name="external_image_excludes"><?php echo ( get_option('external_image_excludes') != '' ? get_option('external_image_excludes') : '' ); ?></textarea></p>
```

### 🔶 BROKEN_ACCESS_CONTROL — `ajax.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler external_image_import_all_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_external_image_import_all_ajax and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          import-external-attachments
Version:         1.5.12
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      update_option('external_image_whichimgs',   esc_html( $_POST['external_image_whi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
