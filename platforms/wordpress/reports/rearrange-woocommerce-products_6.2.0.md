# Vulnerability Scan Report — `rearrange-woocommerce-products` v6.2.0

- Generated: 2026-12-09 11:34:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1b3512a1cef20c1e8875d0644537d06f2182a3c6854a53c3d86c193499b3826`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 11 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Plugin.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rwpp_save_products_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_products_view_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/rearrange-all-products.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/rearrange-all-products.php
+++ b/views/rearrange-all-products.php
@@ -16 +16 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="rwpp_current_page_url" id="rwpp_current_page_url" value="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_attr( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>">
```

### ⚫ XSS — `views/template-parts/header.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -37 +37 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Sort by Products', 'rearrange-woocommerce-products' ); ?></a>
```

### ⚫ XSS — `views/template-parts/header.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -39 +39 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-sortby-categories-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-sortby-categories-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Sort by Categories', 'rearrange-woocommerce-products' ); ?></a>
```

### ⚫ XSS — `views/template-parts/header.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -41 +41 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-sort-presets-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-sort-presets-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `views/template-parts/header.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -48 +48 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-schedules-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-schedules-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `views/template-parts/header.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -55 +55 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-smart-sort-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-smart-sort-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `views/template-parts/header.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -62 +62 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-import-export-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-import-export-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `views/template-parts/header.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -69 +69 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-settings-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-settings-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Settings', 'rearrange-woocommerce-products' ); ?></a>
```

### ⚫ XSS — `views/template-parts/header.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/header.php
+++ b/views/template-parts/header.php
@@ -71 +71 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_attr( admin_url( 'admin.php?page=rwpp-troubleshooting-page' ) ); ?>" class="nav-tab <?php echo ( isset( $_GET['page'] ) && ! empty( $_GET['page'] ) && 'rwpp-troubleshooting-page' === $_GET['page'] ) ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Troubleshooting', 'rearrange-woocommerce-products' ); ?></a>
```

### ⚫ XSS — `views/template-parts/tab-category-products.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/tab-category-products.php
+++ b/views/template-parts/tab-category-products.php
@@ -375 +375 @@
+				// FIX: esc_html( $_GET['term_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="rwpp-preset-category-id" value="<?php echo isset( $_GET['term_id'] ) ? esc_attr( absint( $_GET['term_id'] ) ) : '0'; // phpcs:ignore WordPress.Security.NonceVerification ?>">
```

### ⚫ XSS — `views/template-parts/tab-schedules.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/template-parts/tab-schedules.php
+++ b/views/template-parts/tab-schedules.php
@@ -74 +74 @@
+// FIX: esc_html( $open_new )   /* or esc_attr / wp_kses_post depending on context */
 <div class="rwpp-tab-content rwpp-schedules" data-open-new="<?php echo $open_new ? '1' : '0'; ?>" data-new-preset-id="<?php echo esc_attr( $new_preset_id ); ?>">
```

---

```
======================================
Round Summary

Target:          rearrange-woocommerce-products
Version:         6.2.0
Finding:         broken_access_control via authed-ajax:rwpp_save_products_view
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 11
Root Cause:      wp_ajax_rwpp_save_products_view -> save_products_view_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
