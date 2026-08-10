# Vulnerability Scan Report — `permalink-editor` v0.2.12

- Generated: 2026-08-10 04:16:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cf88b8d4304b32fdb44933609c781550de57a8fe794ef4b68c2e4b73fcc0238`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `index.php:443` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -443 +443 @@
+// FIX: esc_html( $home_url )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $home_url; ?><span id="sample-permalink"><?php echo $display_link; ?></span>
```

### 🟠 XSS — `index.php:449` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -449 +449 @@
+// FIX: esc_html( $home_url )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $home_url; ?><span id="sample-permalink"><?php echo $display_link; ?></span>
```

### 🟠 XSS — `index.php:464` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -464 +464 @@
+// FIX: esc_html( $post_name )   /* or esc_attr / wp_kses_post depending on context */
 <span id="editable-post-name-full"><?php echo $post_name; ?></span>
```

### 🟠 XSS — `index.php:470` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -470 +470 @@
+// FIX: esc_html( $view_link )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $view_link; ?>"
```

---

```
======================================
Round Summary

Target:          permalink-editor
Version:         0.2.12
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <?php echo $home_url; ?><span id="sample-permalink"><?php echo $display_link; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
