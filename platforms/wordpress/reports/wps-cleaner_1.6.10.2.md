# Vulnerability Scan Report — `wps-cleaner` v1.6.10.2

- Generated: 2026-08-06 02:33:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e9a2b62ddc2e9679da8ab399ec2437766dc2780908cba9ec6d174100e7e5bab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 FILE_DELETE — `blocks/settings_media.php:79` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_attachment, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/blocks/settings_media.php
+++ b/blocks/settings_media.php
@@ -79 +79 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					wp_delete_attachment( absint( $_GET['attachment_id'] ) );
```

### ⚪ XSS — `blocks/menu.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -8 +8 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && ! isset( $_GET[ 'tab' ] ) ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -13 +13 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'comment' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -18 +18 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'term' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -23 +23 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'user' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -28 +28 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'option' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -33 +33 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'plugin_theme' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -38 +38 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <!--<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'database' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -43 +43 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'media' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -48 +48 @@
+        // FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-cleaner' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'files' ) ? 'current' : ''; ?>">
```

### 🔶 PHP_OBJECT_INJECTION — `blocks/settings.php:9` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_total_posts, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `blocks/settings.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_total_postmeta, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `blocks/settings_files.php:168` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_dir_size_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `blocks/settings_files.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_dir_size_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `blocks/settings_media.php:738` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_dir_size, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/plugin.php:1083` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_zip_archive_medias is [NO-GUARD | HIGH] with guard=wp_ajax_delete_zip_archive_medias and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/plugin.php:1194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_zip_archive_files is [NO-GUARD | HIGH] with guard=wp_ajax_delete_zip_archive_files and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQL_INJECTION — `classes/helpers.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/helpers.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wps_cleaner_img_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wps-cleaner
Version:         1.6.10.2
Finding:         file_delete via wp_delete_attachment
Status:          inconclusive_authgated
Candidates:      17  FalsePositives(x-verified): 2
Root Cause:      wp_delete_attachment( absint( $_GET['attachment_id'] ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
