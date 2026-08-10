# Vulnerability Scan Report — `archive-control` v1.3.4

- Generated: 2026-08-10 03:30:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d6686c5cfd8dfb5fa22b0cd12eedd648b70dcace99dd4df3a89bd82a3a91df0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `class-archive-control.php:920` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-archive-control.php
+++ b/class-archive-control.php
@@ -920 +920 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=archive-control&tab=post_types" class="nav-tab <?php echo $active_tab == 'post_types' ? 'nav-tab-active' : ''; ?>"><?php _e('Post Types'); ?></a>
```

### 🟠 XSS — `class-archive-control.php:921` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class-archive-control.php
+++ b/class-archive-control.php
@@ -921 +921 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=archive-control&tab=taxonomies" class="nav-tab <?php echo $active_tab == 'taxonomies' ? 'nav-tab-active' : ''; ?>"><?php _e('Taxonomies'); ?></a>
```

## Cross-verified false positives

### ⚫ XSS — `class-archive-control.php:508` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-archive-control.php
+++ b/class-archive-control.php
@@ -508 +508 @@
+						// FIX: esc_html( $archive_control_term_image )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="featured-image-id" name="archive_control_term_meta[image]" type="hidden" value="<?php echo esc_attr( $archive_control_term_image ); ?>" />
```

---

```
======================================
Round Summary

Target:          archive-control
Version:         1.3.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <a href="?page=archive-control&tab=post_types" class="nav-tab <?php echo $active
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
