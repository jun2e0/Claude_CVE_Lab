# Vulnerability Scan Report — `sprout-invoices` v20.8.15

- Generated: 2026-07-25 02:40:32Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `96adf2872f06c76463c88c824f84ca8f4ba9fec71e589038b324ccfa5d5d0f07`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 19 |

## Cross-verified false positives

### ⚫ XSS — `views/admin/addons/free-settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/free-settings.php
+++ b/views/admin/addons/free-settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/addons/free-settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/free-settings.php
+++ b/views/admin/addons/free-settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/addons/settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/settings.php
+++ b/views/admin/addons/settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/addons/settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/settings.php
+++ b/views/admin/addons/settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/importer/admin.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/admin.php
+++ b/views/admin/importer/admin.php
@@ -14 +14 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/importer/admin.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/admin.php
+++ b/views/admin/importer/admin.php
@@ -19 +19 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/importer/importing.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/importing.php
+++ b/views/admin/importer/importing.php
@@ -13 +13 @@
+					// FIX: esc_html( $importer )   /* or esc_attr / wp_kses_post depending on context */
 					var $importer = '<?php if ( isset($_POST['importer'] ) ) echo esc_js( sanitize_text_field( wp_unslash( $_POST['importer'] ) ) ) // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only: POST importer value echoed into JS for display, no state change ?>',
```

### ⚫ XSS — `views/admin/notifications/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/notifications/admin.php
+++ b/views/admin/notifications/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/notifications/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/notifications/admin.php
+++ b/views/admin/notifications/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin-free.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin-free.php
+++ b/views/admin/payment-processors/admin-free.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin-free.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin-free.php
+++ b/views/admin/payment-processors/admin-free.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin.php
+++ b/views/admin/payment-processors/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin.php
+++ b/views/admin/payment-processors/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/reports/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/reports/admin.php
+++ b/views/admin/reports/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/reports/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/reports/admin.php
+++ b/views/admin/reports/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings.php
+++ b/views/admin/settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings.php
+++ b/views/admin/settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/sprout-invoices-support.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/sprout-invoices-support.php
+++ b/views/admin/sprout-invoices-support.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/sprout-invoices-support.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/sprout-invoices-support.php
+++ b/views/admin/sprout-invoices-support.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

---

```
======================================
Round Summary

Target:          sprout-invoices
Version:         20.8.15
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 19
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
