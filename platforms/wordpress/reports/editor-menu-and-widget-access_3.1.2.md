# Vulnerability Scan Report — `editor-menu-and-widget-access` v3.1.2

- Generated: 2026-08-06 07:47:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `324c98c11391d06fdad6ab2642af47369510790f400bf7205c52b8c1cebb91b6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `options/options.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/options.php
+++ b/options/options.php
@@ -25 +25 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <!-- <a href="?page=editorMenuWidgetAccess&tab=roles" class="dashicons-before dashicons-groups nav-tab <?php // echo $active_tab == 'roles' ? 'nav-tab-active' : ''; ?>"><?php // echo __('User roles', 'editor-menu-and-widget-access'); ?></a> -->
```

### ⚪ XSS — `options/options.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/options.php
+++ b/options/options.php
@@ -26 +26 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=editorMenuWidgetAccess&tab=adminMenus" class="dashicons-before dashicons-align-right nav-tab <?php echo $active_tab == 'adminMenus' ? 'nav-tab-active' : ''; ?>"><?php echo __('Admin Menu', 'editor-menu-and-widget-access'); ?></a>
```

### ⚪ XSS — `options/options.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/options.php
+++ b/options/options.php
@@ -27 +27 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=editorMenuWidgetAccess&tab=adminbar" class="dashicons-before dashicons-archive nav-tab <?php echo $active_tab == 'adminbar' ? 'nav-tab-active' : ''; ?>"><?php echo __('Admin Bar', 'editor-menu-and-widget-access'); ?></a>
```

### ⚪ XSS — `options/options.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/options.php
+++ b/options/options.php
@@ -28 +28 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=editorMenuWidgetAccess&tab=help" class="dashicons-before dashicons-editor-help nav-tab <?php echo $active_tab == 'help' ? 'nav-tab-active' : ''; ?>"><?php echo __('Help', 'editor-menu-and-widget-access'); ?></a>
```

---

```
======================================
Round Summary

Target:          editor-menu-and-widget-access
Version:         3.1.2
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <!-- <a href="?page=editorMenuWidgetAccess&tab=roles" class="dashicons-before da
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
