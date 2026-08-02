# Vulnerability Scan Report — `tag-manager-header-body-footer` v3.6.2

- Generated: 2026-08-02 07:19:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f80ddfda1362034609c3f3d221d24687cdd78122550fe60c4b2a989267bc77a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `include/admin-output.php:437` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/admin-output.php
+++ b/include/admin-output.php
@@ -437 +437 @@
+// FIX: esc_html( $storage_notes )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class='form_shortcode_content' name='save_notes' ><?php echo $storage_notes; ?></textarea>
```

### 🟡 XSS — `include/admin-output.php:546` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/admin-output.php
+++ b/include/admin-output.php
@@ -546 +546 @@
+// FIX: esc_html( $custom_lazy_load_data )   /* or esc_attr / wp_kses_post depending on context */
 <textarea class='form_shortcode_content' name='custom_lazy_load_js[]' ><?php echo yydev_tagmanager_html_output($custom_lazy_load_data); ?></textarea>
```

### 🟡 XSS — `include/admin-output.php:621` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/admin-output.php
+++ b/include/admin-output.php
@@ -621 +621 @@
+// FIX: esc_html( $plugin_data_array['exclude_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="exclude_ids" class="input-short" name="exclude_ids" value="<?php echo yydev_tagmanager_html_output($plugin_data_array['exclude_ids']); ?>" />
```

## Cross-verified false positives

### ⚫ XSS — `include/functions.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -65 +65 @@
+        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='output-messsage'> " . esc_html($_GET['message']) . " </div>";
```

### ⚫ XSS — `include/functions.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -69 +69 @@
+        // FIX: esc_html( $_GET['error-message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='error-messsage'><b>Error:</b> " .  esc_html($_GET['error-message']) . " </div>";
```

---

```
======================================
Round Summary

Target:          tag-manager-header-body-footer
Version:         3.6.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      <textarea class='form_shortcode_content' name='save_notes' ><?php echo $storage_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
