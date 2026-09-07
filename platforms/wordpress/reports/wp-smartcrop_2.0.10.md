# Vulnerability Scan Report — `wp-smartcrop` v2.0.10

- Generated: 2026-09-07 11:41:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b1bef3130974c1af3da35763e580a069f4048a22d53a1de04394f5f0e880e3d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wp-smartcrop.php:277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-smartcrop.php
+++ b/wp-smartcrop.php
@@ -277 +277 @@
+// FIX: esc_html( $focus['top'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpsmartcrop_gnomon_h" style="top:  <?php echo $focus['top'];  ?>%;"></div>
```

### 🟢 XSS — `wp-smartcrop.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-smartcrop.php
+++ b/wp-smartcrop.php
@@ -292 +292 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" class="wpsmartcrop_image_focus_left" name="attachments[<?php echo $post->ID; ?>][_wpsmartcrop_image_focus][left]" value="<?php echo $focus['left']; ?>" />
```

---

```
======================================
Round Summary

Target:          wp-smartcrop
Version:         2.0.10
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div class="wpsmartcrop_gnomon_h" style="top:  <?php echo $focus['top'];  ?>%;">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
