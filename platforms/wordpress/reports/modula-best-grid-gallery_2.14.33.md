# Vulnerability Scan Report — `modula-best-grid-gallery` v2.14.33

- Generated: 2026-07-30 01:15:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `138af665bb4bf9d987684999242223c30dfd60ec692909e21043f8340b2b93a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/dashboard/class-modula-dashboard.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard/class-modula-dashboard.php
+++ b/includes/admin/dashboard/class-modula-dashboard.php
@@ -124 +124 @@
+						// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 						class="wpchill_dashboard_header_tab wpchill_dashboard_header_tab_<?php echo $slug; ?> <?php echo( ( $active === $slug ) ? 'tab_active' : '' ); ?>"> <?php echo $tab['name']; ?> </a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-modula-admin.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_lbu_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax modula_lbu_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/libraries/class-modula-review.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epsilon_modula_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/uninstall/class-modula-uninstall.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_uninstall_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax modula_uninstall_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features/migrate/wp-core-gallery/class-modula-wp-core-gallery-importer.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_wp_core_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_core_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/cpt/class-modula-cpt.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula-edit-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_edit_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/cpt/class-modula-cpt.php:1471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/cpt/class-modula-cpt.php
+++ b/includes/admin/cpt/class-modula-cpt.php
@@ -1471 +1471 @@
+			// FIX: esc_html( $_GET['gallery_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="gallery_type" class="post_gallery_type_page" value="<?php echo isset( $_GET['gallery_type'] ) ? esc_attr( $_GET['gallery_type'] ) : 'all'; ?>" />
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -253 +253 @@
+			// FIX: esc_html( $file['dirname'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li><input type="checkbox" value="' . esc_attr( trailingslashit( $file['dirname'] ) ) . esc_attr( $file['basename'] ) . '" ' . checked( $checked, true, false ) . '><a href="#" class="folder" data-path="' . esc_attr( trailingslashit( $file['dirname'] ) ) . esc_attr( $file['basename'] ) . '">' . esc_html( $file['basename'] ) . '</a></li>';
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -282 +282 @@
-			echo '<input type="hidden" value="' . absint($_GET['post_id']) . '" name="post_ID" id="post_ID">'; // phpcs:ignore 
+			// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
+			echo '<input type="hidden" value="' . absint($_GET['post_id']) . '" name="post_ID" id="post_ID">'; // phpcs:ignore
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -292 +292 @@
+					// FIX: esc_html( $file['dirname'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<li><input type="checkbox" value="' . esc_attr( trailingslashit( $file['dirname'] ) ) . esc_attr( $file['basename'] ) . '"><a href="#" class="folder" data-path="' . esc_attr( trailingslashit( $file['dirname'] ) ) . esc_attr( $file['basename'] ) . '">' . esc_html( $file['basename'] ) . '</a></li>';
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -898 +898 @@
+							// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<li>' . esc_html( $file ) . '</li>';
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:1258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -1258 +1258 @@
+					// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<li>' . esc_html( $file ) . '</li>';
```

---

```
======================================
Round Summary

Target:          modula-best-grid-gallery
Version:         2.14.33
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      class="wpchill_dashboard_header_tab wpchill_dashboard_header_tab_<?php echo $slu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
