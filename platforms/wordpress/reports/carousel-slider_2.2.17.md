# Vulnerability Scan Report — `carousel-slider` v2.2.17

- Generated: 2026-08-06 00:31:34Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9b9dbf9cca6b21ba7ed5afe2d0223a0cd98cbfcd9a70bd4a3734833d06bb8f35`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `modules/HeroCarousel/Admin.php:227` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/HeroCarousel/Admin.php
+++ b/modules/HeroCarousel/Admin.php
@@ -227 +227 @@
+// FIX: esc_html( $link_type )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="ContentCarouselLinkFull" style="' . ( 'full' === $link_type ? 'display:block' : 'display:none' ) . '">';
```

### 🟢 XSS — `modules/HeroCarousel/Admin.php:255` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/HeroCarousel/Admin.php
+++ b/modules/HeroCarousel/Admin.php
@@ -255 +255 @@
+// FIX: esc_html( $link_type )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="ContentCarouselLinkButtons" style="' . ( 'button' === $link_type ? 'display:block' : 'display:none' ) . '">';
```

### 🟢 XSS — `modules/HeroCarousel/Admin.php:544` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/HeroCarousel/Admin.php
+++ b/modules/HeroCarousel/Admin.php
@@ -544 +544 @@
+// FIX: esc_html( $bg_image )   /* or esc_attr / wp_kses_post depending on context */
 <span class="delete-bg-img<?php echo ! is_array( $bg_image ) ? ' hidden' : ''; ?>"
```

---

```
======================================
Round Summary

Target:          carousel-slider
Version:         2.2.17
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo '<div class="ContentCarouselLinkFull" style="' . ( 'full' === $link_type ? 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
