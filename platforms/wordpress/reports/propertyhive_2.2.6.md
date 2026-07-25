# Vulnerability Scan Report — `propertyhive` v2.2.6

- Generated: 2026-07-25 01:42:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `00be1239056ad3841d0b1b9cce97c8a7d4fde106e60b3f65046450031a31ace7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 52 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🔵 inconclusive_authgated | 8 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 68 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-description.php:215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-description.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-description.php
@@ -215 +215 @@
+        // FIX: use an allowlist; validate_file($new_num_property_descriptions) and restrict to a known base dir
         $new_num_property_descriptions = count($_POST['_description_name']) - 1; // Minus one because of the template description. Don't want to include this
```

### 🟠 LFI — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-features.php:252` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-features.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-features.php
@@ -252 +252 @@
+            // FIX: use an allowlist; validate_file($new_num_property_features) and restrict to a known base dir
             $new_num_property_features = count($_POST['feature']) - 1; // Minus one because of the template feature. Don't want to include this
```

### 🟠 LFI — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-rooms.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-rooms.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-rooms.php
@@ -237 +237 @@
+        // FIX: use an allowlist; validate_file($new_num_property_rooms) and restrict to a known base dir
         $new_num_property_rooms = count($_POST['_room_name']) - 1; // Minus one because of the template room. Don't want to include this
```

### 🟠 LFI — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-virtual-tours.php:128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-virtual-tours.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-virtual-tours.php
@@ -128 +128 @@
+        // FIX: use an allowlist; validate_file($new_num_property_virtual_tours) and restrict to a known base dir
         $new_num_property_virtual_tours = count($_POST['virtual_tour']) - 1; // Minus one because of the template virtual tour. Don't want to include this
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -42 +42 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_photos"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_photos' ) { echo ' selected'; } ?>>Photos</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -43 +43 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_floorplans"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_floorplans' ) { echo ' selected'; } ?>>Floorplans</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -44 +44 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_epcs"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_epcs' ) { echo ' selected'; } ?>>EPCS</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -45 +45 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_brochures"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_brochures' ) { echo ' selected'; } ?>>Brochures</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -46 +46 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_virtual_tours"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_virtual_tours' ) { echo ' selected'; } ?>>Virtual Tours</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -47 +47 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="summary"<?php if ( isset($_POST['missing']) && $_POST['missing'] == 'summary' ) { echo ' selected'; } ?>>Summary Description</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:48` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -48 +48 @@
+				// FIX: esc_html( $_POST['missing'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="_latitude"<?php if ( isset($_POST['missing']) && $_POST['missing'] == '_latitude' ) { echo ' selected'; } ?>>Map Co-ordinates</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -65 +65 @@
+			            	// FIX: esc_html( $_POST['department'] )   /* or esc_attr / wp_kses_post depending on context */
 			            	if ( isset($_POST['department']) && $_POST['department'] == $key ) { echo ' selected'; }
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:76` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -76 +76 @@
+				// FIX: esc_html( $_POST['on_market'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value=""<?php if ( isset($_POST['on_market']) && $_POST['on_market'] == '' ) { echo ' selected'; } ?>>On Market Properties Only</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:77` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -77 +77 @@
+				// FIX: esc_html( $_POST['on_market'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="all"<?php if ( isset($_POST['on_market']) && $_POST['on_market'] == 'all' ) { echo ' selected'; } ?>>All Properties</option>
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:491` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -491 +491 @@
+			// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 			if ( in_array($metric, $selected_metrics) || empty($selected_metrics) ) { echo ' checked'; }
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:932` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -932 +932 @@
+			        // FIX: esc_html( $metric_one )   /* or esc_attr / wp_kses_post depending on context */
 			        return <?php if ($metric_one == 'price') { echo '"£" + '; } ?>v<?php if ($metric_one == 'price') { echo ' + " PCM"'; } ?>;
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:939` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -939 +939 @@
+			        // FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 			        return <?php if ($metric_two == 'price') { echo '"£" + '; } ?>v<?php if ($metric_two == 'price') { echo ' + " PCM"'; } ?>;
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:970` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -970 +970 @@
+				// FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 				jQuery("#tooltip").html(item.series.label + " of <?php if ($metric_two == 'price') { echo '£'; } ?>" + x<?php if ($metric_two == 'price') { echo ' + " PCM"'; } ?><?php if ($metric_two == 'bedrooms') { echo ' + " bedrooms"'; } ?>)
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:484` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -484 +484 @@
+			// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 			if ( in_array($metric, $selected_metrics) || empty($selected_metrics) ) { echo ' checked'; }
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:929` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -929 +929 @@
+			        // FIX: esc_html( $metric_one )   /* or esc_attr / wp_kses_post depending on context */
 			        return <?php if ($metric_one == 'price') { echo '"£" + '; } ?>v;
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:937` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -937 +937 @@
+			        // FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 			        return <?php if ($metric_two == 'price') { echo '"£" + '; } ?>v;
```

### 🟠 XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:968` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -968 +968 @@
+				// FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 				jQuery("#tooltip").html(item.series.label + " of <?php if ($metric_two == 'price') { echo '£'; } ?>" + x<?php if ($metric_two == 'bedrooms') { echo ' + " bedrooms"'; } ?>)
```

### 🟠 XSS — `includes/admin/settings/class-ph-settings-emails.php:558` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -558 +558 @@
+								// FIX: esc_html( $_GET['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="all"<?php if ( isset($_GET['date_from']) && $_GET['date_from'] == 'all' ) { echo ' selected'; } ?>>All Time</option>
```

### 🟠 SSRF — `includes/class-ph-ajax.php:374` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -374 +374 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post(
```

### 🟠 SSRF — `includes/class-ph-ajax.php:2196` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -2196 +2196 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post(
```

### 🟠 SSRF — `includes/class-ph-ajax.php:2233` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -2233 +2233 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post(
```

### 🟠 XSS — `includes/class-ph-emails.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -324 +324 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Running auto-match in dry run mode. Logging will be output and no emails will be sent.' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:335` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -335 +335 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Auto-match setting enabled: ' . $auto_property_match_enabled . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:344` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -344 +344 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Auto-match setting enabled date: ' . $auto_property_match_enabled_date . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:433` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -433 +433 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Running query to get contacts with args: ' . print_r($args, true) . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -437 +437 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Found ' . $contact_query->found_posts . ' contacts' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:472` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -472 +472 @@
+				// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 				if ( $dry_run === true ) { echo 'Doing contact: ' . get_the_title() . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:477` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -477 +477 @@
+					// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 					if ( $dry_run === true ) { echo 'Invalid email address. Skipping' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:486` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -486 +486 @@
+					// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 					if ( $dry_run === true ) { echo 'Email communication forbidden in contact preferences. Skipping' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:501` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -501 +501 @@
+					// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 					if ( $dry_run === true ) { if ( !empty($dismissed_properties) ) { echo 'Dismissed properties: ' . print_r($dismissed_properties, true) . "<br>\n"; } }
```

### 🟠 XSS — `includes/class-ph-emails.php:509` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -509 +509 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Applicant relationship empty or no department set' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:515` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -515 +515 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Send matching properties disabled' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:521` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -521 +521 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Auto match disabled' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:525` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -525 +525 @@
+						// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 						if ( $dry_run === true ) { echo 'Getting matching properties' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:529` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -529 +529 @@
+						// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 						if ( $dry_run === true ) { echo 'Found ' . count($matching_properties) . ' matching properties' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:538` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -538 +538 @@
+								// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 								if ( $dry_run === true ) { echo 'Already sent properties before: ' . print_r($already_sent_properties, true) . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:546` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -546 +546 @@
+										// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 										if ( $dry_run === true ) { echo 'Property: ' . $already_sent_property_id . ' last sent: ' . $highest_send . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:550` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -550 +550 @@
+										// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 										if ( $dry_run === true ) { echo 'Property: ' . $already_sent_property_id . ' last on market change: ' . $on_market_change_date . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:554` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -554 +554 @@
+										// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 										if ( $dry_run === true ) { echo 'Property: ' . $already_sent_property_id . ' last price change: ' . $price_change_date . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:558` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -558 +558 @@
+											// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 											if ( $dry_run === true ) { echo 'Property: ' . $already_sent_property_id . ' has changed on market since last sent' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:565` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -565 +565 @@
+											// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 											if ( $dry_run === true ) { echo 'Property: ' . $already_sent_property_id . ' has changed price since last sent' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:573` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -573 +573 @@
+								// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 								if ( $dry_run === true ) { echo 'Already sent properties after: ' . print_r($already_sent_properties, true) . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:576` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -576 +576 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Matching properties before removing already sent: ' . print_r($matching_properties, true) . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:588` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -588 +588 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Matching properties after removing already sent: ' . print_r($new_matching_properties, true) . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:596` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -596 +596 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Found ' . count($new_matching_properties) . ' matching properties after removing already sent and dismissed' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:696` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -696 +696 @@
+					// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 					if ( $dry_run === true ) { echo 'No applicant profiles found. Skipping' . "<br>\n"; }
```

### 🟠 XSS — `includes/class-ph-emails.php:701` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -701 +701 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Finished auto-match process' . "<br>\n"; die(); }
```

### 🟢 XSS — `includes/admin/class-ph-admin-post-types.php:799` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-post-types.php
+++ b/includes/admin/class-ph-admin-post-types.php
@@ -799 +799 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'propertyhive_contact_filters', $output );
```

### 🟢 XSS — `includes/admin/post-types/class-ph-admin-cpt-key-date.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/class-ph-admin-cpt-key-date.php
+++ b/includes/admin/post-types/class-ph-admin-cpt-key-date.php
@@ -67 +67 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
@@ -59 +59 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 if ($i == $value) { echo ' selected'; }
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
@@ -79 +79 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 if ($i == $value) { echo ' selected'; }
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php
@@ -67 +67 @@
+// FIX: esc_html( $owner_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="search_propertyhive_contacts"' . ( !empty($owner_contact_ids) ? ' style="display:none"' : '' ) . '>';
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php:386` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-owner.php
@@ -386 +386 @@
+// FIX: esc_html( $owner_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="existing-owner-details"' . ( empty($owner_contact_ids) ? ' style="display:none"' : '' ) . '>';
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-property-residential-sales-details.php:243` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-residential-sales-details.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-property-residential-sales-details.php
@@ -243 +243 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 if ( get_post_meta( $post->ID, '_shared_ownership', true ) != 'yes' ) { echo ' style="display:none"'; }
```

### 🟢 XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-management.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-management.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-management.php
@@ -40 +40 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p class="form-field management-fee-details"' . ( get_post_meta( $post->ID, '_management_type', true ) != 'fully_managed' ? ' style="display:none;"' : '' ) . '>
```

### 🟢 LFI — `includes/class-ph-ajax.php:8115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8115 +8115 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen($tmpfname, "w");
```

### 🟢 PATH_TRAVERSAL — `includes/class-ph-ajax.php:8123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8123 +8123 @@
+// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 fwrite($handle, $zip_contents);
```

### 🟢 PATH_TRAVERSAL — `includes/class-ph-ajax.php:8144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8144 +8144 @@
+// FIX: sanitize_file_name( basename( $tmpfname ) ) + base-dir containment check
 @unlink($tmpfname);
```

### 🟢 PATH_TRAVERSAL — `includes/class-ph-ajax.php:8152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8152 +8152 @@
+// FIX: sanitize_file_name( basename( $tmpfname ) ) + base-dir containment check
 @unlink($tmpfname);
```

### 🟢 HEADER_INJECTION — `includes/ph-core-functions.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/ph-core-functions.php
+++ b/includes/ph-core-functions.php
@@ -136 +136 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 return setcookie( $name, $value, $expire, COOKIEPATH, COOKIE_DOMAIN, $secure );
```

### 🔵 SSRF — `includes/class-ph-ajax.php:839` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -839 +839 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post(
```

### 🔵 SSRF — `includes/class-ph-ajax.php:877` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -877 +877 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post(
```

### 🔵 SSRF — `includes/class-ph-ajax.php:3335` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3335 +3335 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get(
```

### 🔵 XSS — `includes/class-ph-ajax.php:3371` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3371 +3371 @@
+                // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                 $error = 'No co-ordinates returned for the address provided ' . ph_clean($_POST['address']) . ': ' . print_r($body, true);
```

### 🔵 XSS — `includes/class-ph-ajax.php:3376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3376 +3376 @@
+            // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
             $error = 'Failed to parse JSON response from OSM Geocoding service: ' . print_r($response, true);
```

### 🔵 SSRF — `includes/class-ph-ajax.php:4139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -4139 +4139 @@
+                        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                         $response = wp_remote_get(
```

### 🔵 SSRF — `includes/class-ph-ajax.php:8049` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8049 +8049 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get(
```

### 🔵 SSRF — `includes/class-ph-ajax.php:8060` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -8060 +8060 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post(
```

### ⚪ XSS — `includes/admin/views/html-key-dates-quick-edit.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -47 +47 @@
+                        // FIX: esc_html( $due_date_time )   /* or esc_attr / wp_kses_post depending on context */
                         if ( date('H', $due_date_time) == $j ) { echo ' selected'; }
```

### ⚪ XSS — `includes/admin/views/html-key-dates-quick-edit.php:59` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -59 +59 @@
+                        // FIX: esc_html( $due_date_time )   /* or esc_attr / wp_kses_post depending on context */
                         if ( date('i', $due_date_time) == $j ) { echo ' selected'; }
```

### ⚪ XSS — `includes/admin/views/html-key-dates-quick-edit.php:85` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -85 +85 @@
+                                // FIX: esc_html( $_POST['type'] )   /* or esc_attr / wp_kses_post depending on context */
                                 if ( isset( $_POST['type'] ) && $_POST['type'] == $key_date_type_term->term_id ) { echo ' selected'; }
```

### ⚪ XSS — `includes/class-ph-emails.php:433` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -433 +433 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Running query to get contacts with args: ' . print_r($args, true) . "<br>\n"; }
```

### ⚪ XSS — `includes/class-ph-emails.php:501` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -501 +501 @@
+					// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 					if ( $dry_run === true ) { if ( !empty($dismissed_properties) ) { echo 'Dismissed properties: ' . print_r($dismissed_properties, true) . "<br>\n"; } }
```

### ⚪ XSS — `includes/class-ph-emails.php:538` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -538 +538 @@
+								// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 								if ( $dry_run === true ) { echo 'Already sent properties before: ' . print_r($already_sent_properties, true) . "<br>\n"; }
```

### ⚪ XSS — `includes/class-ph-emails.php:573` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -573 +573 @@
+								// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 								if ( $dry_run === true ) { echo 'Already sent properties after: ' . print_r($already_sent_properties, true) . "<br>\n"; }
```

### ⚪ XSS — `includes/class-ph-emails.php:576` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -576 +576 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Matching properties before removing already sent: ' . print_r($matching_properties, true) . "<br>\n"; }
```

### ⚪ XSS — `includes/class-ph-emails.php:588` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -588 +588 @@
+							// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 							if ( $dry_run === true ) { echo 'Matching properties after removing already sent: ' . print_r($new_matching_properties, true) . "<br>\n"; }
```

### ⚪ XSS — `includes/class-ph-emails.php:701` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-emails.php
+++ b/includes/class-ph-emails.php
@@ -701 +701 @@
+		// FIX: esc_html( $dry_run )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $dry_run === true ) { echo 'Finished auto-match process' . "<br>\n"; die(); }
```

### ⚪ XSS — `includes/ph-form-functions.php:1768` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/ph-form-functions.php
+++ b/includes/ph-form-functions.php
@@ -1768 +1768 @@
+    // FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
     echo $output;
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin/post-types/class-ph-admin-meta-boxes.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/class-ph-admin-meta-boxes.php
+++ b/includes/admin/post-types/class-ph-admin-meta-boxes.php
@@ -198 +198 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['post'], home_url() ) )
             wp_redirect( admin_url( 'post.php?post=' . (int)$_GET['post'] . '&action=edit#propertyhive-contact-relationships' ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/post-types/class-ph-admin-meta-boxes.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/class-ph-admin-meta-boxes.php
+++ b/includes/admin/post-types/class-ph-admin-meta-boxes.php
@@ -315 +315 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['post'], home_url() ) )
                     wp_redirect( admin_url( 'post.php?post=' . (int)$_GET['post'] . '&action=edit#propertyhive-contact-relationships' ) );
```

### ⚫ SSRF — `includes/class-ph-ajax.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -237 +237 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post('https://wp-property-hive.com/deactivate-survey.php', array(
```

### ⚫ SSRF — `includes/class-ph-ajax.php:4173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -4173 +4173 @@
+                        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                         $response = wp_remote_get($request_url);
```

### ⚫ XSS — `includes/admin/class-ph-admin-applicant-list.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-applicant-list.php
+++ b/includes/admin/class-ph-admin-applicant-list.php
@@ -69 +69 @@
+                        	// FIX: esc_html( $department )   /* or esc_attr / wp_kses_post depending on context */
                         	echo '>' . esc_html($department) . '</option>';
```

### ⚫ XSS — `includes/admin/class-ph-admin-applicant-list.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-applicant-list.php
+++ b/includes/admin/class-ph-admin-applicant-list.php
@@ -78 +78 @@
+				// FIX: esc_html( $_POST['maximum_price'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="maximum_price" value="<?php if ( isset($_POST['maximum_price']) ) { echo esc_attr( $_POST['maximum_price'] ); } ?>">
```

### ⚫ XSS — `includes/admin/class-ph-admin-applicant-list.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-applicant-list.php
+++ b/includes/admin/class-ph-admin-applicant-list.php
@@ -83 +83 @@
+				// FIX: esc_html( $_POST['maximum_rent'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="maximum_rent" value="<?php if ( isset($_POST['maximum_rent']) ) { echo esc_attr( $_POST['maximum_rent'] ); } ?>">
```

### ⚫ XSS — `includes/admin/class-ph-admin-applicant-list.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-applicant-list.php
+++ b/includes/admin/class-ph-admin-applicant-list.php
@@ -88 +88 @@
+				// FIX: esc_html( $_POST['minimum_bedrooms'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="minimum_bedrooms" class="short" value="<?php if ( isset($_POST['minimum_bedrooms']) ) { echo esc_attr( $_POST['minimum_bedrooms'] ); } ?>">
```

### ⚫ XSS — `includes/admin/class-ph-admin-applicant-list.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-applicant-list.php
+++ b/includes/admin/class-ph-admin-applicant-list.php
@@ -214 +214 @@
+                // FIX: esc_html( $_POST['include_non_send_matching_properties'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="checkbox" name="include_non_send_matching_properties" value="yes"<?php if ( isset($_POST['include_non_send_matching_properties']) && sanitize_text_field($_POST['include_non_send_matching_properties']) == 'yes' ) { echo ' checked'; } ?>>
```

### ⚫ XSS — `includes/admin/class-ph-admin-matching-applicants.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-matching-applicants.php
+++ b/includes/admin/class-ph-admin-matching-applicants.php
@@ -94 +94 @@
+                // FIX: esc_html( $_POST['email_contact_applicant_profile_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="email_contact_applicant_profile_id" value="<?php echo ( isset($_POST['email_contact_applicant_profile_id']) && is_array($_POST['email_contact_applicant_profile_id']) && !empty($_POST['email_contact_applicant_profile_id']) ) ? esc_attr(implode(",", ph_clean($_POST['email_contact_applicant_profile_id']))) : ''; ?>" />
```

### ⚫ XSS — `includes/admin/class-ph-admin-matching-applicants.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-matching-applicants.php
+++ b/includes/admin/class-ph-admin-matching-applicants.php
@@ -126 +126 @@
+        // FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
         jQuery('#mainform').attr('action', '<?php echo admin_url( '?preview_propertyhive_email=true&property_id=' . (int)$_GET['property_id']); ?>');
```

### ⚫ XSS — `includes/admin/class-ph-admin-matching-properties.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-matching-properties.php
+++ b/includes/admin/class-ph-admin-matching-properties.php
@@ -102 +102 @@
+                // FIX: esc_html( $_POST['email_property_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="email_property_id" value="<?php echo ( isset($_POST['email_property_id']) && is_array($_POST['email_property_id']) && !empty($_POST['email_property_id']) ) ? esc_attr(implode(",", ph_clean($_POST['email_property_id']))) : ''; ?>" />
```

### ⚫ XSS — `includes/admin/class-ph-admin-matching-properties.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-matching-properties.php
+++ b/includes/admin/class-ph-admin-matching-properties.php
@@ -134 +134 @@
+        // FIX: esc_html( $_GET['contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
         jQuery('#mainform').attr('action', '<?php echo admin_url( '?preview_propertyhive_email=true&contact_id=' . (int)$_GET['contact_id'] . '&applicant_profile=' . (int)$_GET['applicant_profile'] ); ?>');
```

### ⚫ XSS — `includes/admin/class-ph-admin-merge-contacts.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin-merge-contacts.php
+++ b/includes/admin/class-ph-admin-merge-contacts.php
@@ -164 +164 @@
+                            // FIX: esc_html( $_GET['merge_ids'] )   /* or esc_attr / wp_kses_post depending on context */
                             contact_ids :       '<?php echo esc_js(ph_clean($_GET['merge_ids'])); ?>',
```

### ⚫ SQLI — `includes/admin/class-ph-admin.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ph-admin.php
+++ b/includes/admin/class-ph-admin.php
@@ -898 +898 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $email_log )   /* never interpolate raw */
                 $email_log = $wpdb->get_row( "SELECT * FROM " . $wpdb->prefix . "ph_email_log WHERE email_id = '" . esc_sql( (int)$_GET['email_id'] ) . "'" );
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
@@ -118 +118 @@
+                // FIX: esc_html( $duration )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="' . esc_attr(($duration * 60)) . '"' . ( $value == ($duration * 60) ? 'selected' : '' ) . '>' . esc_html(( $hours > 0 ? $hours . ' hour' . ( $hours != 1 ? 's' : '' ) : '' ) . ( $minutes != '' ? ' '. $minutes . ' minutes' : '' )) . '</option>';
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-event.php
@@ -203 +203 @@
+            // FIX: esc_html( $_GET['appraisal_id'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="_original_appraisal_id" value="' . (int)$_GET['appraisal_id'] . '">';
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-property-owner.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-property-owner.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-appraisal-property-owner.php
@@ -201 +201 @@
+// FIX: esc_html( $_GET['property_owner_contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
 appraisal_selected_property_owners.push({ id: <?php echo (int)$_GET['property_owner_contact_id']; ?>, post_title: '<?php echo esc_js(get_the_title((int)$_GET['property_owner_contact_id'])); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-enquiry-details.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-enquiry-details.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-enquiry-details.php
@@ -94 +94 @@
+        // FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '{ id: ' . (int)$_GET['property_id'] . ', post_title: "' . esc_js($property->get_formatted_full_address()) . '" }';
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php
@@ -94 +94 @@
+        // FIX: esc_html( $applicant_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="_applicant_contact_ids" id="_applicant_contact_ids" value="<?php echo ( !empty($applicant_contact_ids) ? esc_attr(implode('|', $applicant_contact_ids )) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-applicant.php
@@ -182 +182 @@
+                    // FIX: esc_html( $_GET['applicant_contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     offer_selected_applicants.push({ id: <?php echo (int)$_GET['applicant_contact_id']; ?>, post_title: '<?php echo esc_js(get_the_title((int)$_GET['applicant_contact_id'])); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-property.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-property.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-offer-property.php
@@ -99 +99 @@
+// FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
 offer_selected_properties[<?php echo (int)$_GET['property_id']; ?>] = ({ post_title: '<?php echo esc_js($property->get_formatted_full_address()); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
@@ -104 +104 @@
+        // FIX: esc_html( $applicant_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="_applicant_contact_ids" id="_applicant_contact_ids" value="<?php echo ( !empty($applicant_contact_ids) ? esc_attr(implode('|', $applicant_contact_ids )) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
@@ -109 +109 @@
+                // FIX: esc_html( $applicant_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="tenancy_applicant_search"><?php echo esc_html(__(( empty($applicant_contact_ids) ? 'Search Applicants' : 'Add Applicants' ), 'propertyhive')); ?></label>
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-applicant.php
@@ -176 +176 @@
+                    // FIX: esc_html( $_GET['applicant_contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     tenancy_selected_applicants.push({ id: <?php echo (int)$_GET['applicant_contact_id']; ?>, post_title: '<?php echo esc_js(get_the_title((int)$_GET['applicant_contact_id'])); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-property.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-property.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-tenancy-property.php
@@ -99 +99 @@
+// FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
 tenancy_selected_properties.push({ id: <?php echo (int)$_GET['property_id']; ?>, post_title: '<?php echo esc_js($property->get_formatted_full_address()); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php
@@ -94 +94 @@
+        // FIX: esc_html( $applicant_contact_ids )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="_applicant_contact_ids" id="_applicant_contact_ids" value="<?php echo ( !empty($applicant_contact_ids) ? esc_attr(implode('|', $applicant_contact_ids )) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-applicant.php
@@ -181 +181 @@
+                    // FIX: esc_html( $_GET['applicant_contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     viewing_selected_applicants.push({ id: <?php echo (int)$_GET['applicant_contact_id']; ?>, post_title: '<?php echo esc_js(get_the_title((int)$_GET['applicant_contact_id'])); ?>' });
```

### ⚫ XSS — `includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-property.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-property.php
+++ b/includes/admin/post-types/meta-boxes/class-ph-meta-box-viewing-property.php
@@ -99 +99 @@
+// FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
 viewing_selected_properties.push({ id: <?php echo (int)$_GET['property_id']; ?>, post_title: '<?php echo esc_js($property->get_formatted_full_address()); ?>' });
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-incomplete-properties.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-incomplete-properties.php
+++ b/includes/admin/reports/class-ph-report-incomplete-properties.php
@@ -101 +101 @@
+					// FIX: esc_html( $_POST['office_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr(get_the_ID()); ?>"<?php if ( isset($_POST['office_id']) && ($_POST['office_id'] == get_the_ID()) ) { echo ' selected'; } ?>><?php echo esc_html(get_the_title(get_the_ID())); ?></option>
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -414 +414 @@
+				// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr($metric); ?>"<?php if ( $metric == $metric_one ) { echo ' selected'; } ?>><?php echo esc_html($metric_data['label']); ?></option>
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -429 +429 @@
+				// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr($metric); ?>"<?php if ( $metric == $metric_two ) { echo ' selected'; } ?>><?php echo esc_html($metric_data['label']); ?></option>
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:572` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -572 +572 @@
+// FIX: esc_html( $selected_metrics )   /* or esc_attr / wp_kses_post depending on context */
 var selected_metrics = <?php echo json_encode($selected_metrics); ?>;
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -789 +789 @@
+// FIX: esc_html( $metric_one )   /* or esc_attr / wp_kses_post depending on context */
 var metric_one = '<?php echo esc_js($metric_one); ?>';
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php:790` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-lettings-property-stock-analysis.php
@@ -790 +790 @@
+// FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 var metric_two = '<?php echo esc_js($metric_two); ?>';
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -407 +407 @@
+				// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr($metric); ?>"<?php if ( $metric == $metric_one ) { echo ' selected'; } ?>><?php echo esc_html($metric_data['label']); ?></option>
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -422 +422 @@
+				// FIX: esc_html( $metric )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr($metric); ?>"<?php if ( $metric == $metric_two ) { echo ' selected'; } ?>><?php echo esc_html($metric_data['label']); ?></option>
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -566 +566 @@
+// FIX: esc_html( $selected_metrics )   /* or esc_attr / wp_kses_post depending on context */
 var selected_metrics = <?php echo json_encode($selected_metrics); ?>;
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:785` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -785 +785 @@
+// FIX: esc_html( $metric_one )   /* or esc_attr / wp_kses_post depending on context */
 var metric_one = '<?php echo esc_js($metric_one); ?>';
```

### ⚫ XSS — `includes/admin/reports/class-ph-report-sales-property-stock-analysis.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
+++ b/includes/admin/reports/class-ph-report-sales-property-stock-analysis.php
@@ -786 +786 @@
+// FIX: esc_html( $metric_two )   /* or esc_attr / wp_kses_post depending on context */
 var metric_two = '<?php echo esc_js($metric_two); ?>';
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -517 +517 @@
+					// FIX: esc_html( $additional_query_string )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="all"><a href="<?php echo esc_url(admin_url('admin.php?page=ph-settings&tab=email&section=log' . $additional_query_string)); ?>"<?php if ( !isset($_GET['status']) || (isset($_GET['status']) && $_GET['status'] == '') ) { echo ' class="current"'; } ?>>All <span class="count">(<?php echo number_format($emails); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -526 +526 @@
+					// FIX: esc_html( $additional_query_string )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="queued"><a href="<?php echo esc_url(admin_url('admin.php?page=ph-settings&tab=email&section=log&status=queued' . $additional_query_string)); ?>"<?php if ( isset($_GET['status']) && $_GET['status'] == 'queued' ) { echo ' class="current"'; } ?>>Queued <span class="count">(<?php echo number_format($emails); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -535 +535 @@
+					// FIX: esc_html( $additional_query_string )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="failed"><a href="<?php echo esc_url(admin_url('admin.php?page=ph-settings&tab=email&section=log&status=failed' . $additional_query_string)); ?>"<?php if ( isset($_GET['status']) && $_GET['status'] == 'failed' ) { echo ' class="current"'; } ?>>Failed <span class="count">(<?php echo number_format($emails); ?>)</span></a> |</li>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -544 +544 @@
+					// FIX: esc_html( $additional_query_string )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="sent"><a href="<?php echo esc_url(admin_url('admin.php?page=ph-settings&tab=email&section=log&status=sent' . $additional_query_string)); ?>"<?php if ( isset($_GET['status']) && $_GET['status'] == 'sent' ) { echo ' class="current"'; } ?>>Sent <span class="count">(<?php echo number_format($emails); ?>)</span></a></li>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -553 +553 @@
+							// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="status" value="<?php echo ( ( isset($_GET['status']) ) ? esc_attr(ph_clean($_GET['status'])) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -555 +555 @@
+								// FIX: esc_html( $_GET['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr(date("Y-m-d", strtotime("-7 days"))); ?>"<?php if ( isset($_GET['date_from']) && $_GET['date_from'] == date("Y-m-d", strtotime("-7 days")) ) { echo ' selected'; } ?>>Last 7 Days</option>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -556 +556 @@
+								// FIX: esc_html( $_GET['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr(date("Y-m-d", strtotime("-14 days"))); ?>"<?php if ( isset($_GET['date_from']) && $_GET['date_from'] == date("Y-m-d", strtotime("-14 days")) ) { echo ' selected'; } ?>>Last 14 Days</option>
```

### ⚫ XSS — `includes/admin/settings/class-ph-settings-emails.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ph-settings-emails.php
+++ b/includes/admin/settings/class-ph-settings-emails.php
@@ -557 +557 @@
+								// FIX: esc_html( $_GET['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr(date("Y-m-d", strtotime("-30 days"))); ?>"<?php if ( !isset($_GET['date_from']) || ( isset($_GET['date_from']) && $_GET['date_from'] == date("Y-m-d", strtotime("-30 days")) ) ) { echo ' selected'; } ?>>Last 30 Days</option>
```

### ⚫ XSS — `includes/admin/views/html-admin-matching-applicants-email.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-matching-applicants-email.php
+++ b/includes/admin/views/html-admin-matching-applicants-email.php
@@ -8 +8 @@
+// FIX: esc_html( $property )   /* or esc_attr / wp_kses_post depending on context */
 <h1>Emailing <?php echo esc_html($property->get_formatted_full_address()); ?> To <?php echo count($_POST['email_contact_applicant_profile_id']); ?> Suitable Applicant<?php echo count($_POST['email_contact_applicant_profile_id']) != 1 ? 's' : ''; ?></h1>
```

### ⚫ XSS — `includes/admin/views/html-admin-matching-applicants.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-matching-applicants.php
+++ b/includes/admin/views/html-admin-matching-applicants.php
@@ -299 +299 @@
+            // FIX: esc_html( $_GET['property_id'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(get_edit_post_link((int)$_GET['property_id'])); ?>" class="button"><?php echo esc_html(__( 'Cancel', 'propertyhive' )); ?></a>
```

### ⚫ XSS — `includes/admin/views/html-admin-matching-properties-email.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-matching-properties-email.php
+++ b/includes/admin/views/html-admin-matching-properties-email.php
@@ -7 +7 @@
+// FIX: esc_html( $_POST['email_property_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <h1>Emailing <?php echo count($_POST['email_property_id']); ?> Suitable Properties To <?php echo esc_html(get_the_title($contact_id)); ?></h1>
```

### ⚫ XSS — `includes/admin/views/html-admin-matching-properties.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-matching-properties.php
+++ b/includes/admin/views/html-admin-matching-properties.php
@@ -414 +414 @@
+            // FIX: esc_html( $_GET['contact_id'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(get_edit_post_link((int)$_GET['contact_id'])); ?>" class="button"><?php echo esc_html(__( 'Cancel', 'propertyhive' )); ?></a>
```

### ⚫ XSS — `includes/admin/views/html-display-notes.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-display-notes.php
+++ b/includes/admin/views/html-display-notes.php
@@ -373 +373 @@
+	// FIX: esc_html( $note_output )   /* or esc_attr / wp_kses_post depending on context */
 	<li id="no_notes" style="text-align:center;<?php echo (!empty($note_output)) ? 'display:none;' : '';  ?>"><?php if ( isset($_POST['pinned']) && (int)$_POST['pinned'] == 1 ) { echo esc_html(__( 'There are no pinned notes to display', 'propertyhive' )); }else{ echo esc_html(__( 'There are no notes to display', 'propertyhive' )); } ?></li>
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -10 +10 @@
+                // FIX: esc_html( $_POST['description'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="date_description" class="short" value="<?php echo isset( $_POST['description'] ) ? esc_html(ph_clean($_POST['description'])) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -39 +39 @@
+                // FIX: esc_html( $due_date_time )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="date" class="small" name="date_due_quick_edit" id="date_due_quick_edit" value="<?php echo esc_attr(date('Y-m-d', $due_date_time)); ?>" placeholder="">
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -95 +95 @@
+                // FIX: esc_html( $_POST['notes'] )   /* or esc_attr / wp_kses_post depending on context */
                 <textarea id="date_notes_quick_edit" class="short"><?php echo ( isset( $_POST['notes'] ) && $_POST['notes'] != '-' ) ? stripslashes( sanitize_textarea_field($_POST['notes']) ) : ''; ?></textarea>
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -111 +111 @@
+                        // FIX: esc_html( $_POST['description'] )   /* or esc_attr / wp_kses_post depending on context */
                         <label for="book_next_key_date"><?php echo esc_html(__('Book Next ' . ( isset( $_POST['description'] ) ? esc_html(ph_clean($_POST['description'])) : 'Key Date' ) . '?', 'propertyhive')); ?></label>
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -176 +176 @@
+            // FIX: esc_html( $_POST['date_post_id'] )   /* or esc_attr / wp_kses_post depending on context */
             <button type="button" id="<?php echo esc_attr((int)$_POST['date_post_id']); ?>" class="button button-primary save-quick-edit">Update</button>&nbsp;
```

### ⚫ XSS — `includes/admin/views/html-key-dates-quick-edit.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-key-dates-quick-edit.php
+++ b/includes/admin/views/html-key-dates-quick-edit.php
@@ -177 +177 @@
+            // FIX: esc_html( $_POST['date_post_id'] )   /* or esc_attr / wp_kses_post depending on context */
             <button type="button" id="<?php echo esc_attr((int)$_POST['date_post_id']); ?>" class="button cancel-quick-edit">Cancel</button>
```

### ⚫ XSS — `includes/admin/views/html-viewing-event-meta-box.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-viewing-event-meta-box.php
+++ b/includes/admin/views/html-viewing-event-meta-box.php
@@ -31 +31 @@
+        // FIX: esc_html( $start_date_time )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html(date("H:i", strtotime($start_date_time)) . ' on ' . date("l jS F Y", strtotime($start_date_time)));
```

### ⚫ XSS — `includes/admin/views/html-viewing-event-meta-box.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-viewing-event-meta-box.php
+++ b/includes/admin/views/html-viewing-event-meta-box.php
@@ -35 +35 @@
+        // FIX: esc_html( $start_date_time )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="date" class="small" name="_start_date" id="_start_date" value="' . esc_attr(date("Y-m-d", strtotime($start_date_time))) . '" placeholder="">
```

### ⚫ XSS — `includes/admin/views/html-viewing-event-meta-box.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-viewing-event-meta-box.php
+++ b/includes/admin/views/html-viewing-event-meta-box.php
@@ -111 +111 @@
+                // FIX: esc_html( $duration )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="' . esc_attr(($duration * 60)) . '"' . ( $value == ($duration * 60) ? 'selected' : '' ) . '>' . esc_html(( $hours > 0 ? $hours . ' hour' . ( $hours != 1 ? 's' : '' ) : '' ) . ( $minutes != '' ? ' '. $minutes . ' minutes' : '' )) . '</option>';
```

### ⚫ XSS — `includes/admin/views/html-viewing-event-meta-box.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-viewing-event-meta-box.php
+++ b/includes/admin/views/html-viewing-event-meta-box.php
@@ -239 +239 @@
+        // FIX: esc_html( $_GET['viewing_id'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="hidden" name="_original_viewing_id" value="' . esc_attr((int)$_GET['viewing_id']) . '">';
```

### ⚫ XSS — `includes/class-ph-ajax.php:1924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -1924 +1924 @@
+                        // FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo wpautop( wptexturize( wp_kses_post( $note ) ) ); ?>
```

### ⚫ XSS — `includes/class-ph-ajax.php:3348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3348 +3348 @@
+            // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('error' => $error, 'lat' => $lat, 'lng' => $lng));
```

### ⚫ XSS — `includes/class-ph-ajax.php:3355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3355 +3355 @@
+            // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('error' => $error, 'lat' => $lat, 'lng' => $lng));
```

### ⚫ XSS — `includes/class-ph-ajax.php:3379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ph-ajax.php
+++ b/includes/class-ph-ajax.php
@@ -3379 +3379 @@
+        // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode(array('error' => $error, 'lat' => $lat, 'lng' => $lng));
```

### ⚫ XSS — `includes/ph-form-functions.php:1755` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ph-form-functions.php
+++ b/includes/ph-form-functions.php
@@ -1755 +1755 @@
+// FIX: esc_html( $_REQUEST[$key] )   /* or esc_attr / wp_kses_post depending on context */
 var selected_availability = '<?php echo ( isset($_REQUEST[$key]) && $_REQUEST[$key] != '' ? (int)$_REQUEST[$key] : '' ); ?>';
```

---

```
======================================
Round Summary

Target:          propertyhive
Version:         2.2.6
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      84  FalsePositives(x-verified): 68
Root Cause:      $new_num_property_descriptions = count($_POST['_description_name']) - 1; // Minu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
