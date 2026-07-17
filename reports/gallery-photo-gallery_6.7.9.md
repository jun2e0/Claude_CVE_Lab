# Vulnerability Scan Report — `gallery-photo-gallery` v6.7.9

- Generated: 2026-07-17 05:18:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c24c1f4c432795cc142c6cc708a18672016baa215b595a1201e63d8b6396655`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/lists/class-gallery-photo-gallery-categories-list-table.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-gallery-photo-gallery-categories-list-table.php
+++ b/includes/lists/class-gallery-photo-gallery-categories-list-table.php
@@ -63 +63 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `includes/lists/class-gallery-photo-gallery-gpg-categories-list-table.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-gallery-photo-gallery-gpg-categories-list-table.php
+++ b/includes/lists/class-gallery-photo-gallery-gpg-categories-list-table.php
@@ -64 +64 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `includes/lists/class-gallery-photo-gallery-list-table.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-gallery-photo-gallery-list-table.php
+++ b/includes/lists/class-gallery-photo-gallery-list-table.php
@@ -247 +247 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, "ARRAY_A" );
```

### 🔵 OPEN_REDIRECT — `admin/partials/categories/gallery-photo-gallery-categories-display.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/categories/gallery-photo-gallery-categories-display.php
+++ b/admin/partials/categories/gallery-photo-gallery-categories-display.php
@@ -17 +17 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
             wp_redirect(add_query_arg('error', 'permissions', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### 🔵 OPEN_REDIRECT — `admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
+++ b/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
@@ -17 +17 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(add_query_arg('error', 'permissions', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚪ XSS — `admin/partials/actions/gallery-photo-gallery-admin-actions.php:877` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/actions/gallery-photo-gallery-admin-actions.php
+++ b/admin/partials/actions/gallery-photo-gallery-admin-actions.php
@@ -877 +877 @@
+                // FIX: esc_html( $accordion_active )   /* or esc_attr / wp_kses_post depending on context */
                 <ul class="ays-accordion ays_accordion <?php echo $accordion_active; ?>" id="page_<?php echo $i; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/categories/gallery-photo-gallery-categories-display.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/categories/gallery-photo-gallery-categories-display.php
+++ b/admin/partials/categories/gallery-photo-gallery-categories-display.php
@@ -42 +42 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-gpg-add-new-button ays-gpg-add-new-button-new-design"> %s '  . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/categories/gallery-photo-gallery-categories-display.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/categories/gallery-photo-gallery-categories-display.php
+++ b/admin/partials/categories/gallery-photo-gallery-categories-display.php
@@ -65 +65 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-gpg-add-new-button ays-gpg-add-new-button-new-design"> %s '  . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
+++ b/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
@@ -42 +42 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-gpg-add-new-button ays-gpg-add-new-button-new-design"> %s '  . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
+++ b/admin/partials/gallery-categories/gallery-photo-gallery-gpg-categories-display.php
@@ -65 +65 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-gpg-add-new-button ays-gpg-add-new-button-new-design"> %s '  . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/gallery-photo-gallery-admin-display.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-photo-gallery-admin-display.php
+++ b/admin/partials/gallery-photo-gallery-admin-display.php
@@ -52 +52 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-gpg-add-new-button ays-gpg-add-new-button-new-design"> %s '  . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/gallery-photo-gallery-admin-display.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-photo-gallery-admin-display.php
+++ b/admin/partials/gallery-photo-gallery-admin-display.php
@@ -78 +78 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action ays-gpg-add-new-button-video ays-gpg-add-new-button-new-design"> %s ' . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/gallery-photo-gallery-admin-display.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gallery-photo-gallery-admin-display.php
+++ b/admin/partials/gallery-photo-gallery-admin-display.php
@@ -99 +99 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action ays-gpg-add-new-button-video ays-gpg-add-new-button-new-design"> %s ' . __('Add New', 'gallery-photo-gallery') . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg); ?>
```

### ⚫ XSS — `includes/lists/class-gallery-photo-gallery-list-table.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-gallery-photo-gallery-list-table.php
+++ b/includes/lists/class-gallery-photo-gallery-list-table.php
@@ -116 +116 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a style="" href="?page=<?php echo esc_attr( $_REQUEST['page'] ); ?>" class="button action-button"><?php echo esc_html__( "Clear filters", 'gallery-photo-gallery' ); ?></a>
```

---

```
======================================
Round Summary

Target:          gallery-photo-gallery
Version:         6.7.9
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 8
Root Cause:      $result = $wpdb->get_results( $sql, 'ARRAY_A' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
