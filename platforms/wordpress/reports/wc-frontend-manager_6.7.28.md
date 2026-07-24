# Vulnerability Scan Report — `wc-frontend-manager` v6.7.28

- Generated: 2026-07-24 07:19:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17fcd1036e29f0e83c99880788911f3ef268b14b6f247f6efe21c11ab6ea4ed7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `controllers/orders/wcfm-controller-dokan-orders.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-dokan-orders.php
+++ b/controllers/orders/wcfm-controller-dokan-orders.php
@@ -89 +89 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### ⚪ XSS — `views/settings/wcfm-view-wcfmmarketplace-settings.php:971` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/settings/wcfm-view-wcfmmarketplace-settings.php
+++ b/views/settings/wcfm-view-wcfmmarketplace-settings.php
@@ -971 +971 @@
-																			<?php //echo get_user_meta($user_id, 'stripe_user_id', true); 
+																			// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
+																			<?php //echo get_user_meta($user_id, 'stripe_user_id', true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-wcfm-ajax.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcfm_menu_toggler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcfm_menu_toggler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `controllers/notice/wcfm-controller-notice-reply.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/notice/wcfm-controller-notice-reply.php
+++ b/controllers/notice/wcfm-controller-notice-reply.php
@@ -45 +45 @@
+				// FIX: esc_html( $wcfm_notice_messages['reply_published'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '{"status": true, "message": "' . esc_html( $wcfm_notice_messages['reply_published'] ) . '", "redirect": "' . esc_url( get_wcfm_notice_view_url( absint($_POST['topic_id']) ) . '#topic_reply_' . $new_notice_id ) . '"}';
```

### ⚫ XSS — `core/class-wcfm-ajax.php:546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -546 +546 @@
+                // FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<li class="product_cats_checklist_item checklist_item_' . esc_attr($term->term_id) . '" data-item="' . esc_attr($term->term_id) . '">';
```

### ⚫ XSS — `core/class-wcfm-ajax.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -549 +549 @@
+                    // FIX: esc_html( $nbsp )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<label class="selectit">' . $nbsp . '<input type="checkbox" class="wcfm-checkbox" name="product_custom_taxonomies[' . $taxonomy . '][]" value="' . esc_attr($term->term_id) . '" checked />' . esc_html($term->name) . '</label>';
```

### ⚫ XSS — `core/class-wcfm-ajax.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -551 +551 @@
+                    // FIX: esc_html( $nbsp )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<label class="selectit">' . $nbsp . '<input type="checkbox" class="wcfm-checkbox" name="product_cats[]" value="' . esc_attr($term->term_id) . '" checked /><span>' . esc_html($term->name) . '</span></label>';
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -541 +541 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
 				$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries WHERE ID IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -542 +542 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries_meta WHERE enquiry_id IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -543 +543 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries_response WHERE enquiry_id IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ XSS — `views/reports/wcfm-view-reports-dokan-sales-by-date.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-dokan-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-dokan-sales-by-date.php
@@ -63 +63 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Sales BY Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-sales-by-date.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-sales-by-date.php
@@ -63 +63 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Sales BY Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
@@ -91 +91 @@
+				// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo __('Sales by', 'wc-frontend-manager') . ' ' . apply_filters( 'wcfm_sold_by_label', '', __( 'Store', 'wc-frontend-manager') ); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
@@ -97 +97 @@
+				// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e('Sales by Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php
@@ -61 +61 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Sales BY Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php
@@ -62 +62 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Sales BY Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcvendors-sales-by-date.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcvendors-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcvendors-sales-by-date.php
@@ -61 +61 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Sales BY Date', 'wc-frontend-manager'); ?> - <?php echo esc_html( sprintf( _x( 'From %s to %s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

---

```
======================================
Round Summary

Target:          wc-frontend-manager
Version:         6.7.28
Finding:         sqli via wpdb->get_var
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 14
Root Cause:      $total_items = $wpdb->get_var( $sql );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
