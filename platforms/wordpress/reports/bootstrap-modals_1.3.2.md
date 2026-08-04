# Vulnerability Scan Report — `bootstrap-modals` v1.3.2

- Generated: 2026-08-04 06:44:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `18ed86418cacedb7d0a18c47a61db3ba40b5ea8876e3d6a974e6f0a89a25c3e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `inc/options-page-wrapper.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options-page-wrapper.php
+++ b/inc/options-page-wrapper.php
@@ -15 +15 @@
+// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 <a href="?page=bootstrap-modal&tab=plugin_options" class="nav-tab <?php echo $active_tab == 'plugin_options' ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('Plugin Options', 'bootstrap-modal'); ?></a>
```

### ⚫ XSS — `inc/options-page-wrapper.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options-page-wrapper.php
+++ b/inc/options-page-wrapper.php
@@ -16 +16 @@
+// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 <a href="?page=bootstrap-modal&tab=markup_options" class="nav-tab <?php echo $active_tab == 'markup_options' ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('Markup Instructions', 'bootstrap-modal'); ?></a>
```

### ⚫ XSS — `inc/options-page-wrapper.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options-page-wrapper.php
+++ b/inc/options-page-wrapper.php
@@ -17 +17 @@
+// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 <a href="?page=bootstrap-modal&tab=shortcode_options" class="nav-tab <?php echo $active_tab == 'shortcode_options' ? 'nav-tab-active' : ''; ?>"><?php esc_attr_e('Shortcode', 'bootstrap-modal'); ?></a>
```

---

```
======================================
Round Summary

Target:          bootstrap-modals
Version:         1.3.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
