# Vulnerability Scan Report — `plugin-organizer` v10.2.5

- Generated: 2026-07-23 05:16:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db6b79c70c77b4ca62a366050606887becc9c68c180fb6235acf7b47eb97c3d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `tpl/postMetaBox.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl/postMetaBox.php
+++ b/tpl/postMetaBox.php
@@ -105 +105 @@
+						// FIX: esc_html( $postType )   /* or esc_attr / wp_kses_post depending on context */
 						print '<option value="' . $postType . '" ' . (($targetPostType == $postType)? 'selected="selected" ':'') . '>' . $postType . '</option>';
```

### ⚪ XSS — `tpl/postMetaBox.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl/postMetaBox.php
+++ b/tpl/postMetaBox.php
@@ -245 +245 @@
+			// FIX: esc_html( $adminPage )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" onclick="PO_display_ui_dialog('Legend', '<div class=\'legend-continaer active-plugin-legend\'>Enabled and Active</div><div class=\'legend-continaer inactive-plugin-legend\'>Enabled and Inactive</div><div class=\'legend-continaer disabled-plugin-legend\'>Disabled</div><?php print ($adminPage != 'PO_global_plugins')? "<div class=\'legend-continaer global-disabled-plugin-legend\'>Globally Disabled</div>":""; ?>');return false;">
```

### ⚪ XSS — `tpl/postMetaBox.php:273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl/postMetaBox.php
+++ b/tpl/postMetaBox.php
@@ -273 +273 @@
+			// FIX: esc_html( $adminPage )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" onclick="PO_display_ui_dialog('Legend', '<div class=\'legend-continaer active-plugin-legend\'>Enabled and Active</div><div class=\'legend-continaer inactive-plugin-legend\'>Enabled and Inactive</div><div class=\'legend-continaer disabled-plugin-legend\'>Disabled</div><?php print ($adminPage != 'PO_global_plugins')? "<div class=\'legend-continaer global-disabled-plugin-legend\'>Globally Disabled</div>":""; ?>');return false;">
```

---

```
======================================
Round Summary

Target:          plugin-organizer
Version:         10.2.5
Finding:         xss via print
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      print '<option value="' . $postType . '" ' . (($targetPostType == $postType)? 's
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
