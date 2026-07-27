# Vulnerability Scan Report — `flying-scripts` v1.2.4

- Generated: 2026-07-27 13:19:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1216440f843bf8b1524c7e2fc173867de01b007a7c0a4ae2443678cccee27b8c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `settings/scripts.php:26` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings/scripts.php
+++ b/settings/scripts.php
@@ -26 +26 @@
+// FIX: esc_html( $include_list )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="flying_scripts_include_list" rows="4" cols="50"><?php echo implode('&#10;', $include_list); ?></textarea>
```

### 🟢 XSS — `settings/scripts.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings/scripts.php
+++ b/settings/scripts.php
@@ -32 +32 @@
+// FIX: esc_html( $timeout )   /* or esc_attr / wp_kses_post depending on context */
 <select name="flying_scripts_timeout" value="<?php echo $timeout; ?>">
```

### 🟢 XSS — `settings/scripts.php:36` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings/scripts.php
+++ b/settings/scripts.php
@@ -36 +36 @@
+// FIX: esc_html( $timeout )   /* or esc_attr / wp_kses_post depending on context */
 <option value="4" <?php if ($timeout == 4) {echo 'selected';} ?>>4s</option>
```

### 🟢 XSS — `settings/scripts.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings/scripts.php
+++ b/settings/scripts.php
@@ -40 +40 @@
+// FIX: esc_html( $timeout )   /* or esc_attr / wp_kses_post depending on context */
 <option value="8" <?php if ($timeout == 8) {echo 'selected';} ?>>8s</option>
```

### ⚪ XSS — `settings/view.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/view.php
+++ b/settings/view.php
@@ -17 +17 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         class="nav-tab <?php echo $active_tab == 'settings' ? 'nav-tab-active' : ''; ?>">Settings</a>
```

### ⚪ XSS — `settings/view.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/view.php
+++ b/settings/view.php
@@ -19 +19 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         class="nav-tab <?php echo $active_tab == 'faq' ? 'nav-tab-active' : ''; ?>">FAQ</a>
```

### ⚪ XSS — `settings/view.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/view.php
+++ b/settings/view.php
@@ -21 +21 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         class="nav-tab <?php echo $active_tab == 'optimize-more' ? 'nav-tab-active' : ''; ?>">Optimize More!</a>
```

---

```
======================================
Round Summary

Target:          flying-scripts
Version:         1.2.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <textarea name="flying_scripts_include_list" rows="4" cols="50"><?php echo implo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
