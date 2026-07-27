# Vulnerability Scan Report — `gallery-with-thumbnail-slider` v8.3.1

- Generated: 2026-07-27 10:00:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebce3c74c50f0ec7f9e207776373ab173cfe1fcf5ae5f6ef5d14c4008ec2b3c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 6 |

## Findings (candidates / confirmed)

### 🟢 XSS — `gwts-vertical-slider.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -71 +71 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gwts-verti-checkbx" type="checkbox" id="enable_vrticle_gal" name="enable_vrticle_gal" value="1" <?php if(!empty(get_post_meta($post->ID, '_gwtsvertical_gal', true))){echo "checked"; } ?>>
```

### 🟢 XSS — `gwts-vertical-slider.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -76 +76 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gwts-verti-checkbx" type="checkbox" name="enable_image_zoom" value="1" <?php if(!empty(get_post_meta($post->ID, '_gwtsimage_zoom', true))){echo "checked"; } ?>>
```

### 🟢 XSS — `gwts-vertical-slider.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -81 +81 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gwts-verti-checkbx" type="checkbox" name="enable_hide_title" value="1" <?php if(!empty(get_post_meta($post->ID, '_gwtshide_title', true))){echo "checked"; } ?>>
```

### 🟢 XSS — `gwts-vertical-slider.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -86 +86 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gwts-verti-checkbx" type="checkbox" name="enable_hide_description" value="1" <?php if(!empty(get_post_meta($post->ID, '_gwtshide_description', true))){echo "checked"; } ?>>
```

### 🟢 XSS — `gwts-vertical-slider.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -92 +92 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <option value="left" <?php if(get_post_meta($post->ID, '_gwtsslider_alignment', true) == "left"){echo "selected";} ?>>Left</option>
```

### 🟢 XSS — `gwts-vertical-slider.php:132` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gwts-vertical-slider.php
+++ b/gwts-vertical-slider.php
@@ -132 +132 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gwts-verti-checkbx" type="checkbox" name="gwtsVerticalcontrl" value="1" <?php if(!empty(get_post_meta($post->ID, '_gwtsVerticalcontrl', true))){echo "checked"; } ?>>
```

---

```
======================================
Round Summary

Target:          gallery-with-thumbnail-slider
Version:         8.3.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <input class="gwts-verti-checkbx" type="checkbox" id="enable_vrticle_gal" name="
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
