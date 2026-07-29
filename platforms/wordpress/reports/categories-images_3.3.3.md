# Vulnerability Scan Report — `categories-images` v3.3.3

- Generated: 2026-07-29 03:09:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `98da3c69ebd2fc4257e69537948e383eceddba13938915b5a9702e50e470c6c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `templates/admin.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -22 +22 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <div id="zci-tab-settings" class="zci-tab-content <?php echo $active_tab == 'settings' ? 'active' : ''; ?>">
```

### ⚪ XSS — `templates/admin.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -39 +39 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <div id="zci-tab-documentation" class="zci-tab-content <?php echo $active_tab == 'documentation' ? 'active' : ''; ?>">
```

### ⚪ XSS — `templates/admin.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -48 +48 @@
+                    // FIX: esc_html( $active_subtab )   /* or esc_attr / wp_kses_post depending on context */
                     <div id="zci-subtab-php" class="zci-subtab-content <?php echo $active_subtab == 'php' ? 'active' : ''; ?>">
```

### ⚪ XSS — `templates/admin.php:108` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -108 +108 @@
+                    // FIX: esc_html( $active_subtab )   /* or esc_attr / wp_kses_post depending on context */
                     <div id="zci-subtab-shortcodes" class="zci-subtab-content <?php echo $active_subtab == 'shortcodes' ? 'active' : ''; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `templates/admin.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -16 +16 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=zci_settings&tab=settings" class="nav-tab <?php echo $active_tab == 'settings' ? 'nav-tab-active' : ''; ?>" data-tab="settings"><?php esc_html_e('Settings', 'categories-images'); ?></a>
```

### ⚫ XSS — `templates/admin.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -17 +17 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=zci_settings&tab=documentation" class="nav-tab <?php echo $active_tab == 'documentation' ? 'nav-tab-active' : ''; ?>" data-tab="documentation"><?php esc_html_e('Documentation', 'categories-images'); ?></a>
```

### ⚫ XSS — `templates/admin.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -43 +43 @@
+                        // FIX: esc_html( $active_subtab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=zci_settings&tab=documentation&subtab=php" class="nav-tab <?php echo $active_subtab == 'php' ? 'nav-tab-active' : ''; ?>" data-subtab="php"><?php esc_html_e('PHP Usage', 'categories-images'); ?></a>
```

### ⚫ XSS — `templates/admin.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -44 +44 @@
+                        // FIX: esc_html( $active_subtab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=zci_settings&tab=documentation&subtab=shortcodes" class="nav-tab <?php echo $active_subtab == 'shortcodes' ? 'nav-tab-active' : ''; ?>" data-subtab="shortcodes"><?php esc_html_e('Shortcodes', 'categories-images'); ?></a>
```

---

```
======================================
Round Summary

Target:          categories-images
Version:         3.3.3
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      <div id="zci-tab-settings" class="zci-tab-content <?php echo $active_tab == 'set
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
