# Vulnerability Scan Report — `easy-form` v2.8.1

- Generated: 2026-07-17 16:49:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbe57b969e50742d8de977cade6ceb505c0f50f0de204171abb6c261b66283d4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/lists/class-ays-form-maker-each-entry-list-table.php:744` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-each-entry-list-table.php
+++ b/includes/lists/class-ays-form-maker-each-entry-list-table.php
@@ -744 +744 @@
+// FIX: json_decode($role) OR unserialize($role, ['allowed_classes' => false])
 $role = maybe_unserialize($value->v);
```

### 🟡 SQLI — `includes/lists/class-ays-form-maker-entries-list-table.php:126` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-entries-list-table.php
+++ b/includes/lists/class-ays-form-maker-entries-list-table.php
@@ -126 +126 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `includes/lists/class-ays-form-maker-form-categories-list-table.php:225` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-form-categories-list-table.php
+++ b/includes/lists/class-ays-form-maker-form-categories-list-table.php
@@ -225 +225 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `includes/lists/class-ays-form-maker-forms-list-table.php:307` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-forms-list-table.php
+++ b/includes/lists/class-ays-form-maker-forms-list-table.php
@@ -307 +307 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🔵 OPEN_REDIRECT — `admin/partials/forms/actions/ays-form-maker-forms-actions-options.php:330` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/actions/ays-form-maker-forms-actions-options.php
+++ b/admin/partials/forms/actions/ays-form-maker-forms-actions-options.php
@@ -330 +330 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
         wp_redirect( $url );
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/forms/ays-form-maker-form-categories-display.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/ays-form-maker-form-categories-display.php
+++ b/admin/partials/forms/ays-form-maker-form-categories-display.php
@@ -32 +32 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-form-add-new-button ays-form-add-new-button-new-design"> %s ' . esc_html__( 'Add New', "easy-form" ) . '</a>', esc_attr( sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) ) ), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `admin/partials/forms/ays-form-maker-form-categories-display.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/ays-form-maker-form-categories-display.php
+++ b/admin/partials/forms/ays-form-maker-form-categories-display.php
@@ -56 +56 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-form-add-new-button ays-form-add-new-button-new-design"> %s ' . esc_html__( 'Add New', "easy-form" ) . '</a>', esc_attr( sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) ) ), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `admin/partials/forms/ays-form-maker-forms-display.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/ays-form-maker-forms-display.php
+++ b/admin/partials/forms/ays-form-maker-forms-display.php
@@ -64 +64 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-form-add-new-button ays-form-add-new-button-new-design"> %s ' . esc_html__('Add New', "easy-form") . '</a>', esc_attr( sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) ) ), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `admin/partials/forms/ays-form-maker-forms-display.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/ays-form-maker-forms-display.php
+++ b/admin/partials/forms/ays-form-maker-forms-display.php
@@ -90 +90 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-form-add-new-button ays-form-add-new-button-new-design"> %s ' . esc_html__('Add New', "easy-form") . '</a>', esc_attr( sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) ) ), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `admin/partials/forms/ays-form-maker-forms-display.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/forms/ays-form-maker-forms-display.php
+++ b/admin/partials/forms/ays-form-maker-forms-display.php
@@ -111 +111 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo sprintf( '<a href="?page=%s&action=%s" class="ays-form-add-new-button-video ays-form-add-new-button-new-design"> %s ' . esc_html__('Add New', "easy-form") . '</a>', esc_attr(sanitize_text_field( wp_unslash( $_REQUEST['page'] ) )), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `admin/partials/popups/ays-form-maker-popups-display.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/popups/ays-form-maker-popups-display.php
+++ b/admin/partials/popups/ays-form-maker-popups-display.php
@@ -18 +18 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-form-add-new-button ays-form-add-new-button-new-design"> %s ' . esc_html__( 'Add New', "easy-form" ) . '</a>', esc_attr( isset($_REQUEST['page']) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ), 'add', wp_kses($plus_icon_svg, $plus_icon_svg_allowed_html));
```

### ⚫ XSS — `includes/lists/class-ays-form-maker-entries-list-table.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-entries-list-table.php
+++ b/includes/lists/class-ays-form-maker-entries-list-table.php
@@ -80 +80 @@
-        echo esc_attr(sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) )); ?>" class="button"><?php echo esc_html__( "Clear filters", "easy-form" ); 
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
+        echo esc_attr(sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) )); ?>" class="button"><?php echo esc_html__( "Clear filters", "easy-form" );
```

### ⚫ XSS — `includes/lists/class-ays-form-maker-form-categories-list-table.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-form-categories-list-table.php
+++ b/includes/lists/class-ays-form-maker-form-categories-list-table.php
@@ -106 +106 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_attr( sanitize_text_field( wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' ) ) ); ?>" class="button"><?php echo esc_html__( "Clear filters", "easy-form" ); ?></a>
```

### ⚫ XSS — `includes/lists/class-ays-form-maker-forms-list-table.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-form-maker-forms-list-table.php
+++ b/includes/lists/class-ays-form-maker-forms-list-table.php
@@ -163 +163 @@
-            echo esc_url( add_query_arg( 'page', esc_attr(sanitize_text_field(wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' )))) ); ?>" 
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
+            echo esc_url( add_query_arg( 'page', esc_attr(sanitize_text_field(wp_unslash( isset($_REQUEST['page']) ? $_REQUEST['page'] : '' )))) ); ?>"
```

---

```
======================================
Round Summary

Target:          easy-form
Version:         2.8.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 9
Root Cause:      $role = maybe_unserialize($value->v);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
