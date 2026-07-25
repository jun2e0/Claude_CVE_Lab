# Vulnerability Scan Report — `atum-stock-manager-for-woocommerce` v2.0.3.1

- Generated: 2026-07-25 06:20:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c5f9bb31ef836abd8219cfe8c855742b6d33fce0152a95ae4039b2e73bcea85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `classes/Addons/Updater.php:553` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Addons/Updater.php
+++ b/classes/Addons/Updater.php
@@ -553 +553 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟠 XSS — `classes/Addons/Updater.php:570` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Addons/Updater.php
+++ b/classes/Addons/Updater.php
@@ -570 +570 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:white;padding:10px;">' . $version_info->sections['changelog'] . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 SQLI — `classes/InboundStock/Lists/ListTable.php:447` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/InboundStock/Lists/ListTable.php
+++ b/classes/InboundStock/Lists/ListTable.php
@@ -447 +447 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $po_products )   /* never interpolate raw */
 $po_products = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟡 SQLI — `classes/StockCentral/Lists/ListTable.php:798` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/StockCentral/Lists/ListTable.php
+++ b/classes/StockCentral/Lists/ListTable.php
@@ -798 +798 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $product_results )   /* never interpolate raw */
 $product_results = $wpdb->get_results( $sql, OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟡 SQLI — `classes/StockCentral/Lists/ListTable.php:874` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/StockCentral/Lists/ListTable.php
+++ b/classes/StockCentral/Lists/ListTable.php
@@ -874 +874 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $product_results )   /* never interpolate raw */
 $product_results = $wpdb->get_results( $sql, OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 RCE — `classes/Cache/AtumCache.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $cache_key)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/Cache/AtumCache.php
+++ b/classes/Cache/AtumCache.php
@@ -168 +168 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $from_storage, $value );
```

### 🟢 RCE — `classes/Cache/AtumCache.php:248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $cache_key/$value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/Cache/AtumCache.php
+++ b/classes/Cache/AtumCache.php
@@ -248 +248 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $persistent_value ) + allowlist
 $persistent_value = call_user_func( $to_storage, $value );
```

### 🟢 XSS — `classes/Components/AtumListTables/AtumListTable.php:3323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Components/AtumListTables/AtumListTable.php
+++ b/classes/Components/AtumListTables/AtumListTable.php
@@ -3323 +3323 @@
+// FIX: esc_html( $tag )   /* or esc_attr / wp_kses_post depending on context */
 echo "<$tag $scope $id $class>$column_display_name</$tag>"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 LFI — `classes/Inc/Helpers.php:3835` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $exclude/$include/$term)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Inc/Helpers.php
+++ b/classes/Inc/Helpers.php
@@ -3835 +3835 @@
+// FIX: use an allowlist; validate_file($join_query) and restrict to a known base dir
 $join_query = implode( "\n", apply_filters( 'atum/search_products/join_clauses', $join_clauses, $term, $type, $include_variations, $statuses, $limit, $include, $exclude ) );
```

### 🟢 LFI — `classes/Inc/Helpers.php:3848` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $exclude/$include/$term)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Inc/Helpers.php
+++ b/classes/Inc/Helpers.php
@@ -3848 +3848 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if ( ! empty( $include ) && is_array( $include ) ) {
```

### 🟢 LFI — `classes/Inc/Helpers.php:3878` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $exclude/$include/$term)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Inc/Helpers.php
+++ b/classes/Inc/Helpers.php
@@ -3878 +3878 @@
+// FIX: use an allowlist; validate_file($where_query) and restrict to a known base dir
 $where_query = implode( ' AND ', apply_filters( 'atum/search_products/where_clauses', $where_clauses, $term, $type, $include_variations, $statuses, $limit, $include, $exclude ) );
```

### 🔵 LFI — `classes/Inc/Ajax.php:1402` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Inc/Ajax.php
+++ b/classes/Inc/Ajax.php
@@ -1402 +1402 @@
+		// FIX: use an allowlist; validate_file($include_ids) and restrict to a known base dir
 		$include_ids = ! empty( $_GET['include'] ) ? explode( ',', wp_unslash( $_GET['include'] ) ) : [];
```

### ⚪ XSS — `classes/InventoryLogs/InventoryLogs.php:328` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/InventoryLogs/InventoryLogs.php
+++ b/classes/InventoryLogs/InventoryLogs.php
@@ -328 +328 @@
+					// FIX: esc_html( $types[ $log_type ] )   /* or esc_attr / wp_kses_post depending on context */
 					echo $types[ $log_type ]; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Inc/Ajax.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atum_rated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax rated() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Inc/Ajax.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atum_hide_marketing_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketing_popup_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Inc/Ajax.php:167` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atum_hide_marketing_dashboard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketing_dashboard_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/Components/AtumListTables/AtumListTable.php:547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Components/AtumListTables/AtumListTable.php
+++ b/classes/Components/AtumListTables/AtumListTable.php
@@ -547 +547 @@
+		// FIX: esc_html( $_REQUEST['product_type'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo Helpers::product_types_dropdown( isset( $_REQUEST['product_type'] ) ? esc_attr( $_REQUEST['product_type'] ) : '', 'wc-enhanced-select atum-enhanced-select dropdown_product_type auto-filter' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `classes/Components/AtumListTables/AtumListTable.php:3639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Components/AtumListTables/AtumListTable.php
+++ b/classes/Components/AtumListTables/AtumListTable.php
@@ -3639 +3639 @@
+			// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( __( " with query '%s'", ATUM_TEXT_DOMAIN ), stripslashes( esc_attr( $_REQUEST['s'] ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `classes/MetaBoxes/ProductDataMetaBoxes.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/MetaBoxes/ProductDataMetaBoxes.php
+++ b/classes/MetaBoxes/ProductDataMetaBoxes.php
@@ -270 +270 @@
+			// FIX: esc_html( $out_stock_threshold )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" value="<?php echo esc_attr( $out_stock_threshold ?: '' ) ?>" name="<?php echo esc_attr( $out_stock_threshold_field_name ) ?>" id="<?php echo esc_attr( $out_stock_threshold_field_id ) ?>">
```

### ⚫ XSS — `views/list-tables/search-by-column-field.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/list-tables/search-by-column-field.php
+++ b/views/list-tables/search-by-column-field.php
@@ -27 +27 @@
+					// FIX: esc_html( $_REQUEST['atum_search_column'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo esc_html( ucwords( $_REQUEST['atum_search_column'] ) ) ?>
```

### ⚫ XSS — `views/list-tables/search-by-column-field.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/list-tables/search-by-column-field.php
+++ b/views/list-tables/search-by-column-field.php
@@ -46 +46 @@
+					// FIX: esc_html( $_REQUEST['atum_search_column'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="atum_search_column" value="<?php echo esc_attr( $_REQUEST['atum_search_column'] ?? '' ) ?>">
```

### ⚫ XSS — `views/list-tables/search-by-column-field.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/list-tables/search-by-column-field.php
+++ b/views/list-tables/search-by-column-field.php
@@ -63 +63 @@
+		// FIX: esc_html( $_REQUEST['atum_post_search'] )   /* or esc_attr / wp_kses_post depending on context */
 		name="atum_post_search"<?php echo ! empty( $_REQUEST['atum_post_search'] ) ? 'value="' . esc_attr( $_REQUEST['atum_post_search'] ) . '"' : '' ?>
```

---

```
======================================
Round Summary

Target:          atum-stock-manager-for-woocommerce
Version:         2.0.3.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 6
Root Cause:      $version_info->sections = maybe_unserialize( $version_info->sections );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
