# Vulnerability Scan Report — `responsive-slider` v0.1.9

- Generated: 2026-08-11 07:50:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa37d7ae95b86bfb0e11abb54880e84f4dd290de5b0dbaa0f50ff7c127bc153a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `responsive-slider.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/responsive-slider.php
+++ b/responsive-slider.php
@@ -244 +244 @@
+// FIX: esc_html( $slider )   /* or esc_attr / wp_kses_post depending on context */
 $slider .= '<a href="' . get_post_meta( $post->ID, "_slide_link_url", true ) . '" title="' .  the_title_attribute ( array( 'echo' => 0 ) ) . '" >';
```

### 🟢 XSS — `responsive-slider.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/responsive-slider.php
+++ b/responsive-slider.php
@@ -253 +253 @@
+// FIX: esc_html( $slider )   /* or esc_attr / wp_kses_post depending on context */
 $slider .= '<h2 class="slide-title"><a href="' . get_post_meta( $post->ID, "_slide_link_url", true ) . '" title="' . the_title_attribute ( array( 'echo' => 0 ) ) . '" >' . get_the_title() . '</a></h2>';
```

### 🟢 XSS — `responsive-slider.php:566` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/responsive-slider.php
+++ b/responsive-slider.php
@@ -566 +566 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="' . get_post_meta( $post->ID, "_slide_link_url", true ) . '" target="_blank" >' . get_post_meta( $post->ID, "_slide_link_url", true ) . '</a>';
```

---

```
======================================
Round Summary

Target:          responsive-slider
Version:         0.1.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $slider .= '<a href="' . get_post_meta( $post->ID, "_slide_link_url", true ) . '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
