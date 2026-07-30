# Vulnerability Scan Report — `search-analytics` v1.5.0

- Generated: 2026-07-30 01:35:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89a89e7d3b284df63d7da3d9069e9b925070bb3aaae670985dcf4422550209a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ XSS — `admin/includes/class.stats.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -141 +141 @@
+                                    // FIX: esc_html( $_REQUEST['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="date_from" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['date_from'] ) ) ) ?>">
```

### ⚫ XSS — `admin/includes/class.stats.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -144 +144 @@
+                                    // FIX: esc_html( $_REQUEST['date_to'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="date_to" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['date_to'] ) ) ) ?>">
```

### ⚫ XSS — `admin/includes/class.stats.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -147 +147 @@
+                                    // FIX: esc_html( $_REQUEST['period_view'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="period_view" value="<?php echo (int) $_REQUEST['period_view'] ?>">
```

### ⚫ XSS — `admin/includes/class.stats.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -150 +150 @@
+                                    // FIX: esc_html( $_REQUEST['results_view'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="results_view" value="<?php echo (int) $_REQUEST['results_view'] ?>">
```

### ⚫ XSS — `admin/includes/class.stats.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -153 +153 @@
+                                    // FIX: esc_html( $_REQUEST['grouped_view'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="grouped_view" value="<?php echo (int) $_REQUEST['grouped_view'] ?>">
```

### ⚫ XSS — `admin/includes/class.stats.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class.stats.php
+++ b/admin/includes/class.stats.php
@@ -156 +156 @@
+                                    // FIX: esc_html( $_REQUEST['search-term'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" name="search-term" value="<?php echo (int) $_REQUEST['search-term'] ?>">
```

---

```
======================================
Round Summary

Target:          search-analytics
Version:         1.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
