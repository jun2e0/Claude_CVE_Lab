# Vulnerability Scan Report — `quick-view-and-buy-now-for-woocommerce` v1.7

- Generated: 2026-07-20 14:45:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f5f06db27a71e7a19b05426c8b09f81b615202fd8ed43bc355439ba61aac88a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 8 |

## Cross-verified false positives

### ⚫ XSS — `includes/Settings.php:730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -730 +730 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key ) ); ?>" class="nav-tab<?php echo ( ! isset( $_GET['fields'] ) || isset( $_GET['fields'] ) && 'quick_view' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Quick View', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -732 +732 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=add_to_cart' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'add_to_cart' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Add To Cart - Direct Checkout', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -734 +734 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=buy_now' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'buy_now' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Buy Now', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -736 +736 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=direct_purchase' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'direct_purchase' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Direct Purchase', 'quick-view-and-buy-now-for-woocommerce' ); ?><?php $this->core->new_keyword( 'Premium', false ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -738 +738 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=loading_screen' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'loading_screen' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Loading Screen', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:740` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -740 +740 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=quantity' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'quantity' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Quantity Input', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:742` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -742 +742 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=checkout' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'checkout' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Checkout', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/Settings.php:744` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -744 +744 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=wc-settings&tab=' . $this->settings_tab_key . '&fields=custom_css' ) ); ?>" class="nav-tab<?php echo ( isset( $_GET['fields'] ) && 'custom_css' === sanitize_text_field( wp_unslash( $_GET['fields'] ) ) ) ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Custom CSS', 'quick-view-and-buy-now-for-woocommerce' ); ?></a>
```

---

```
======================================
Round Summary

Target:          quick-view-and-buy-now-for-woocommerce
Version:         1.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 8
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
