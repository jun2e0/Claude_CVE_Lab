# Vulnerability Scan Report — `continuous-image-carousel-with-lightbox` v1.0.20

- Generated: 2026-08-10 05:14:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8151988ae45321ad1797ae20a77c788976884a25ca1774a87ebc564c78923591`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 8 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `continuous-image-carousel-with-lightbox.php:1016` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/continuous-image-carousel-with-lightbox.php
+++ b/continuous-image-carousel-with-lightbox.php
@@ -1016 +1016 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query ,ARRAY_A);
```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2464` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2465` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2486` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2488` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2489` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `continuous-image-carousel-with-lightbox.php:2490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `continuous-image-carousel-with-lightbox.php:1655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/continuous-image-carousel-with-lightbox.php
+++ b/continuous-image-carousel-with-lightbox.php
@@ -1655 +1655 @@
+                                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="imageid" id="imageid" value="<?php echo (int) htmlentities(strip_tags($_GET['id']),ENT_QUOTES);?>">
```

### ⚫ XSS — `continuous-image-carousel-with-lightbox.php:2288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=continuous_thumbnail_slider_plus_lightbox_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          continuous-image-carousel-with-lightbox
Version:         1.0.20
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      $rows = $wpdb->get_results ( $query ,ARRAY_A);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
