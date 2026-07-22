# Vulnerability Scan Report — `wpcargo` v8.0.3

- Generated: 2026-07-22 09:53:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd1957b8e4f6c537058fa3554974e20c64d4efea5c0033c1df3e6d81d3feceaa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/classes/class-wpc-print-admin.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-print-admin.php
+++ b/admin/classes/class-wpc-print-admin.php
@@ -35 +35 @@
+// FIX: json_decode($packages) OR unserialize($packages, ['allowed_classes' => false])
 $packages               = maybe_unserialize( get_post_meta( $shipment_id,'wpc-multiple-package', TRUE) );
```

### 🟢 DESERIALIZE — `admin/classes/class-wpc-metabox.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-metabox.php
+++ b/admin/classes/class-wpc-metabox.php
@@ -37 +37 @@
+// FIX: json_decode($shipments_update) OR unserialize($shipments_update, ['allowed_classes' => false])
 $shipments_update 	= maybe_unserialize( get_post_meta( $post->ID, 'wpcargo_shipments_update', TRUE) );
```

### 🟢 DESERIALIZE — `admin/classes/class-wpc-metabox.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-metabox.php
+++ b/admin/classes/class-wpc-metabox.php
@@ -347 +347 @@
+// FIX: json_decode($shipments) OR unserialize($shipments, ['allowed_classes' => false])
 $shipments 				= maybe_unserialize( get_post_meta( $post->ID, 'wpcargo_shipments_update', true ) );
```

### 🟢 DESERIALIZE — `admin/classes/class-wpcargo.php:93` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpcargo.php
+++ b/admin/classes/class-wpcargo.php
@@ -93 +93 @@
+// FIX: json_decode($history) OR unserialize($history, ['allowed_classes' => false])
 $history =  maybe_unserialize(get_post_meta($shipment_id, 'wpcargo_shipments_update', true));
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-wpc-export-extend.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_import_option_ajax_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_import_option_ajax_request() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `admin/classes/class-wpc-print-admin.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-print-admin.php
+++ b/admin/classes/class-wpc-print-admin.php
@@ -93 +93 @@
+// FIX: json_decode($packages) OR unserialize($packages, ['allowed_classes' => false])
 $packages 			= maybe_unserialize( get_post_meta( $shipmentID,'wpc-multiple-package', TRUE) );
```

### ⚫ LFI — `admin/classes/class-wpc-print-admin.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-print-admin.php
+++ b/admin/classes/class-wpc-print-admin.php
@@ -184 +184 @@
+// FIX: use an allowlist; validate_file($label_template_url) and restrict to a known base dir
 <?php require_once( $label_template_url ); ?>
```

### ⚫ DESERIALIZE — `admin/classes/class-wpc-custom-table.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wpc-custom-table.php
+++ b/admin/classes/class-wpc-custom-table.php
@@ -206 +206 @@
+// FIX: json_decode($wpcargo_shipments_update) OR unserialize($wpcargo_shipments_update, ['allowed_classes' => false])
 $wpcargo_shipments_update = maybe_unserialize( get_post_meta( $post_id, 'wpcargo_shipments_update', true ) );
```

### ⚫ XSS — `admin/includes/filters.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -23 +23 @@
+						// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="'.trim( esc_html($val) ).'" '.$selected_val.'>'.trim( esc_html($val) ).'</option>';
```

### ⚫ XSS — `admin/includes/filters.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -39 +39 @@
+						// FIX: esc_html( $objShipmentCat )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="'. esc_html( $objShipmentCat->slug ).'" '.$selectedCategory.'>'.esc_html($objShipmentCat->name).' ('.esc_html($objShipmentCat->count).')</option>';
```

### ⚫ XSS — `admin/includes/filters.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -49 +49 @@
+				// FIX: esc_html( $agent_details )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="'.(int)esc_html($agent_details->ID).'" '.$selected_val.'>'.esc_html($user_fullname).'</option>';
```

### ⚫ XSS — `admin/includes/filters.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -60 +60 @@
+					// FIX: esc_html( $shipper_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="'.(int)esc_html($shipper_id) .'" '.$selected_val.'>'.esc_html($user_fullname).'</option>';
```

### ⚫ XSS — `admin/includes/filters.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -73 +73 @@
+				// FIX: esc_html( $shipper_details )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="'.esc_html($shipper_details).'" '.$selected_val.'>'.esc_html($shipper_details).'</option>';
```

### ⚫ XSS — `admin/includes/filters.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/filters.php
+++ b/admin/includes/filters.php
@@ -86 +86 @@
+				// FIX: esc_html( $receiver_details )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="'.esc_html($receiver_details).'" '.$selected_val.'>'.esc_html($receiver_details).'</option>';
```

### ⚫ XSS — `templates/report.tpl.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/report.tpl.php
+++ b/templates/report.tpl.php
@@ -3 +3 @@
+            // FIX: esc_html( $_REQUEST['search-shipper'] )   /* or esc_attr / wp_kses_post depending on context */
             <p><strong class="left-lbl"><?php esc_html_e('Shipper Name:','wpcargo'); ?></strong> <input id="search-shipper" type="text" name="search-shipper" value="<?php echo isset($_REQUEST['search-shipper']) ? esc_html( $_REQUEST['search-shipper'] ) : '';  ?>" /></p>
```

### ⚫ XSS — `templates/report.tpl.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/report.tpl.php
+++ b/templates/report.tpl.php
@@ -18 +18 @@
+				// FIX: esc_html( $_REQUEST['date-from'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="wpcargo-datepicker" type="text" id="wpcargo-import-form" name="date-from" value="<?php echo isset($_REQUEST['date-from']) ? esc_html( $_REQUEST['date-from'] ) : ''; ?>" required />
```

### ⚫ XSS — `templates/report.tpl.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/report.tpl.php
+++ b/templates/report.tpl.php
@@ -20 +20 @@
+				// FIX: esc_html( $_REQUEST['date-to'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="wpcargo-datepicker" type="text" id="wpcargo-import-to" name="date-to" value="<?php echo isset($_REQUEST['date-to']) ? esc_html( $_REQUEST['date-to'] ) : ''; ?>" required />
```

### ⚫ BROKEN_ACCESS_CONTROL — `admin/classes/class-wpc-export-extend.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:update_import_option_ajax_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Authenticated ajax update_import_option_ajax_request() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpcargo
Version:         8.0.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 13
Root Cause:      $packages               = maybe_unserialize( get_post_meta( $shipment_id,'wpc-mu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
