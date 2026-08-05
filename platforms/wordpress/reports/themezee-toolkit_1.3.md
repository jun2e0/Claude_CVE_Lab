# Vulnerability Scan Report — `themezee-toolkit` v1.3

- Generated: 2026-08-05 06:34:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dfb0460820ea4a0cab0e8f6965b789aab9a76dbca5414677142b0200e9273d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/admin/class-themezee-plugins-page.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-themezee-plugins-page.php
+++ b/includes/admin/class-themezee-plugins-page.php
@@ -79 +79 @@
+// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 <div id="themezee-plugins-tab-<?php echo $active_tab; ?>" class="themezee-plugins-tab-content">
```

## Cross-verified false positives

### ⚫ XSS — `includes/modules/class-tztk-infinite-scroll.php:1277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/class-tztk-infinite-scroll.php
+++ b/includes/modules/class-tztk-infinite-scroll.php
@@ -1277 +1277 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `includes/modules/class-tztk-widget-visibility.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/class-tztk-widget-visibility.php
+++ b/includes/modules/class-tztk-widget-visibility.php
@@ -265 +265 @@
+			// FIX: esc_html( $_POST['widget-conditions-visible'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="widget-conditions-visible" value="<?php if ( isset( $_POST['widget-conditions-visible'] ) ) { echo esc_attr( $_POST['widget-conditions-visible'] ); } else { ?>0<?php } ?>" />
```

---

```
======================================
Round Summary

Target:          themezee-toolkit
Version:         1.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      <div id="themezee-plugins-tab-<?php echo $active_tab; ?>" class="themezee-plugin
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
