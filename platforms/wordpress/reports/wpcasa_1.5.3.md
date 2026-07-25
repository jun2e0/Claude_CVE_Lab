# Vulnerability Scan Report — `wpcasa` v1.5.3

- Generated: 2026-07-25 02:22:58Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `1380cbf139f5fe38a6dda180f7c90548a8b16619524d3be4f7e4bff5049b47b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 9 |

## Cross-verified false positives

### ⚫ XSS — `includes/admin/views/page-tools.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/page-tools.php
+++ b/includes/admin/views/page-tools.php
@@ -17 +17 @@
+                        // FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
                         window.history.pushState({}, "Hide", "<?php echo esc_url( sanitize_url( $_SERVER['PHP_SELF'] ) ) . '?page=wpsight-settings'; ?>")
```

### ⚫ XSS — `templates/listing-print.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listing-print.php
+++ b/templates/listing-print.php
@@ -11 +11 @@
+// FIX: esc_html( $listing_id )   /* or esc_attr / wp_kses_post depending on context */
 $listing_id = absint( $_GET['print'] );
```

### ⚫ XSS — `templates/listings-panel-select.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -14 +14 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'date' && $_GET['order'] == 'asc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'date', 'order' => 'asc' ) ) ); ?>"><?php echo esc_html( $args['labels']['date'] ); ?> (<?php echo esc_html( $args['labels']['asc'] ); ?>)</option>
```

### ⚫ XSS — `templates/listings-panel-select.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -16 +16 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'date' && $_GET['order'] == 'desc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'date', 'order' => 'desc' ) ) ); ?>"><?php echo esc_html( $args['labels']['date'] ); ?> (<?php echo esc_html( $args['labels']['desc'] ); ?>)</option>
```

### ⚫ XSS — `templates/listings-panel-select.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -18 +18 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'price' && $_GET['order'] == 'asc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'price', 'order' => 'asc' ) ) ); ?>"><?php echo esc_html( $args['labels']['price'] ); ?> (<?php echo esc_html( $args['labels']['asc'] ); ?>)</option>
```

### ⚫ XSS — `templates/listings-panel-select.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -20 +20 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'price' && $_GET['order'] == 'desc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'price', 'order' => 'desc' ) ) ); ?>"><?php echo esc_html( $args['labels']['price'] ); ?> (<?php echo esc_html( $args['labels']['desc'] ); ?>)</option>
```

### ⚫ XSS — `templates/listings-panel-select.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -22 +22 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'title' && $_GET['order'] == 'asc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'title', 'order' => 'asc' ) ) ); ?>"><?php echo esc_html( $args['labels']['title'] ); ?> (<?php echo esc_html( $args['labels']['asc'] ); ?>)</option>
```

### ⚫ XSS — `templates/listings-panel-select.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listings-panel-select.php
+++ b/templates/listings-panel-select.php
@@ -24 +24 @@
+		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 		<option<?php if ( $_GET['orderby'] == 'title' && $_GET['order'] == 'desc' ) echo ' selected="selected"'; ?> value="<?php echo esc_url( add_query_arg( array( 'orderby' => 'title', 'order' => 'desc' ) ) ); ?>"><?php echo esc_html( $args['labels']['title'] ); ?> (<?php echo esc_html( $args['labels']['desc'] ); ?>)</option>
```

### ⚫ XSS — `templates/search-form.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/search-form.php
+++ b/templates/search-form.php
@@ -27 +27 @@
+		// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="page_id" type="hidden" value="<?php echo absint( $_GET['page_id'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          wpcasa
Version:         1.5.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 9
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
