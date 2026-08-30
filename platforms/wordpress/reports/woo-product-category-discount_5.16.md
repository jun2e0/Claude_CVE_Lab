# Vulnerability Scan Report — `woo-product-category-discount` v5.16

- Generated: 2026-08-30 06:48:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c86a7445ac5a8c80b6981587a0134b5e053b6c0fb12f439b18246bf0507f8bf2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/class-woo-product-category-discount-list-table-original.php:780` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-list-table-original.php
+++ b/admin/class-woo-product-category-discount-list-table-original.php
@@ -780 +780 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### ⚪ CONTENT_DELETE — `admin/class-woo-product-category-discount-admin.php:1432` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-admin.php
+++ b/admin/class-woo-product-category-discount-admin.php
@@ -1432 +1432 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$this->wpdb->delete( $this->wpdb->prefix . 'wpcd_discount_taxonomies', [ 'discount_id' => $discount_data['id'] ] );
```

### ⚪ CONTENT_DELETE — `admin/class-woo-product-category-discount-admin.php:1433` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-admin.php
+++ b/admin/class-woo-product-category-discount-admin.php
@@ -1433 +1433 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$this->wpdb->delete( $this->wpdb->prefix . 'wpcd_discounts', [ 'id' => $discount_data['id'] ] );
```

## Cross-verified false positives

### ⚫ SQLI — `admin/class-woo-product-category-discount-admin.php:1527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-admin.php
+++ b/admin/class-woo-product-category-discount-admin.php
@@ -1527 +1527 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $discounts )   /* never interpolate raw */
 		$discounts = $this->wpdb->get_col( $this->wpdb->prepare("SELECT id FROM {$this->wpdb->prefix}wpcd_discounts WHERE status = 1 AND discount_type IN (0,1) AND (start_date IS NULL OR %s >= start_date) AND (end_date IS NULL OR %s <= end_date)", date('Y-m-d H:i:s'), date('Y-m-d H:i:s')) );
```

### ⚫ XSS — `admin/class-woo-product-category-discount-list-table-original.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-list-table-original.php
+++ b/admin/class-woo-product-category-discount-list-table-original.php
@@ -396 +396 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `admin/class-woo-product-category-discount-list-table-original.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-list-table-original.php
+++ b/admin/class-woo-product-category-discount-list-table-original.php
@@ -400 +400 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `admin/class-woo-product-category-discount-list-table-original.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-list-table-original.php
+++ b/admin/class-woo-product-category-discount-list-table-original.php
@@ -403 +403 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `admin/class-woo-product-category-discount-list-table-original.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-category-discount-list-table-original.php
+++ b/admin/class-woo-product-category-discount-list-table-original.php
@@ -406 +406 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          woo-product-category-discount
Version:         5.16
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
