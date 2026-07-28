# Vulnerability Scan Report — `category-posts-in-custom-menu` v3.0.6

- Generated: 2026-07-28 04:47:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce9d2dae84fe227821a746e6dc3d18fec4d82f0deee9a4f6eb107b031ae174bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `category-posts-in-custom-menu.php:511` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/category-posts-in-custom-menu.php
+++ b/category-posts-in-custom-menu.php
@@ -511 +511 @@
+// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 class="edit-menu-item-cpcm-unfold" name="menu-item-cpcm-unfold[<?php echo $item_id; ?>]" <?php checked(get_post_meta($item_id, "_cpcm-unfold", true), true) ?> />
```

### 🟢 XSS — `category-posts-in-custom-menu.php:563` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/category-posts-in-custom-menu.php
+++ b/category-posts-in-custom-menu.php
@@ -563 +563 @@
+// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 name="menu-item-cpcm-item-titles[<?php echo $item_id; ?>]" rows="4"><?php $item_titles = get_post_meta($item_id, "_cpcm-item-titles", true);
```

---

```
======================================
Round Summary

Target:          category-posts-in-custom-menu
Version:         3.0.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      class="edit-menu-item-cpcm-unfold" name="menu-item-cpcm-unfold[<?php echo $item_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
