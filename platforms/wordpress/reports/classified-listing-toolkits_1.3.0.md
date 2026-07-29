# Vulnerability Scan Report — `classified-listing-toolkits` v1.3.0

- Generated: 2026-07-29 01:55:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b55526ab1b0f0f386906e8546b55f73ed412fef86104929f7c13b1ea0babac71`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 21 |

## Cross-verified false positives

### ⚫ XSS — `includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
+++ b/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
@@ -145 +145 @@
+										// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 										<option value="<?php echo esc_attr( $key ); ?>"<?php echo isset( $_GET['filters']['ad_type'] ) && trim( sanitize_text_field( wp_unslash( $_GET['filters']['ad_type'] ) ) ) == $key ? ' selected' : ''; // phpcs:ignore ?>><?php echo esc_html( $listing_type ); ?></option>
```

### ⚫ XSS — `includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
+++ b/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
@@ -155 +155 @@
+							// FIX: esc_html( $settings['keywordPlaceholder'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" name="q" class="rtcl-search-input" placeholder="<?php echo esc_attr( $settings['keywordPlaceholder'] ); ?>" value="<?php echo isset( $_GET['q'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['q'] ) ) ) : ''; // phpcs:ignore ?>" />
```

### ⚫ XSS — `includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
+++ b/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
@@ -258 +258 @@
+								// FIX: esc_html( $settings['minPricePlaceholder'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="number" name="filters[price][min]" class="rtcl-search-input rtcl-price-min" placeholder="<?php echo esc_attr( $settings['minPricePlaceholder'] ); ?>" value="<?php echo isset( $_GET['filters']['price']['min'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['filters']['price']['min'] ) ) ) : ''; // phpcs:ignore ?>" />
```

### ⚫ XSS — `includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
+++ b/includes/divi-5/server/Modules/SearchForm/SearchFormTraits/RenderCallbackTrait.php
@@ -259 +259 @@
+								// FIX: esc_html( $settings['maxPricePlaceholder'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="number" name="filters[price][max]" class="rtcl-search-input rtcl-price-max" placeholder="<?php echo esc_attr( $settings['maxPricePlaceholder'] ); ?>" value="<?php echo isset( $_GET['filters']['price']['max'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['filters']['price']['max'] ) ) ) : ''; // phpcs:ignore ?>" />
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -73 +73 @@
+                                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr( $key ); ?>" <?php echo isset( $_GET['filters']['ad_type'] ) && trim( sanitize_text_field(wp_unslash($_GET['filters']['ad_type'])) ) == $key ? ' selected' : null; //phpcs:ignore?>><?php echo esc_html( $listing_type ); ?></option>
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -152 +152 @@
+                                   // FIX: esc_html( $_GET['geo_address'] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo ! empty( $_GET['geo_address'] ) ? esc_attr( sanitize_text_field(wp_unslash($_GET['geo_address'])) ) : '' //phpcs:ignore?>"
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -157 +157 @@
+                                   // FIX: esc_html( $_GET['center_lat'] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo ! empty( $_GET['center_lat'] ) ? esc_attr( sanitize_text_field(wp_unslash($_GET['center_lat'])) ) : '' //phpcs:ignore?>">
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -159 +159 @@
+                                   // FIX: esc_html( $_GET['center_lng'] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo ! empty( $_GET['center_lng'] ) ? esc_attr( sanitize_text_field(wp_unslash($_GET['center_lng'])) ) : '' //phpcs:ignore?>">
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -169 +169 @@
+                                       // FIX: esc_html( $_GET['distance'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo ! empty( $_GET['distance'] ) ? absint( sanitize_text_field($_GET['distance']) ) : 30 //phpcs:ignore?>"
```

### ⚫ XSS — `templates/divi/search-form/listing-search.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/divi/search-form/listing-search.php
+++ b/templates/divi/search-form/listing-search.php
@@ -276 +276 @@
+							       // FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 							       echo esc_attr( sanitize_text_field( wp_unslash( ( $_GET['q'] ) ) ) ); //phpcs:ignore
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/custom-field.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/custom-field.php
+++ b/templates/elementor/search-sortable/fields/custom-field.php
@@ -87 +87 @@
+                            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="<?php echo esc_attr( $key ); ?>" <?php echo isset( $_GET[ 'cf_' . $cfField ] )
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/location-field.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/location-field.php
+++ b/templates/elementor/search-sortable/fields/location-field.php
@@ -53 +53 @@
+            // FIX: esc_html( $_GET['geo_address'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id='rtc-geo-search' type="text" name="geo_address" autocomplete="off" value="<?php echo ! empty( $_GET['geo_address'] ) ? esc_attr( sanitize_text_field( $_GET['geo_address'] ) ) : ''; //phpcs:ignore?>" placeholder="<?php esc_html_e( 'Select a location', 'classified-listing-toolkits' ); ?>" class="rtcl-form-control rtcl-geo-address-input"/>
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/location-field.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/location-field.php
+++ b/templates/elementor/search-sortable/fields/location-field.php
@@ -55 +55 @@
+            // FIX: esc_html( $_GET['center_lat'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="latitude" name="center_lat" value="<?php echo ! empty( $_GET['center_lat'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['center_lat'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/location-field.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/location-field.php
+++ b/templates/elementor/search-sortable/fields/location-field.php
@@ -56 +56 @@
+            // FIX: esc_html( $_GET['center_lng'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="longitude" name="center_lng" value="<?php echo ! empty( $_GET['center_lng'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['center_lng'] ) ) ) : ''; //phpcs:ignore?>">
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/location-field.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/location-field.php
+++ b/templates/elementor/search-sortable/fields/location-field.php
@@ -73 +73 @@
+                // FIX: esc_html( $radius_placeholder )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="number" class="rtcl-form-control-range rtcl-range-slider-input rtcl-form-control" title='<?php echo esc_attr( $radius_placeholder ); ?>' placeholder="<?php echo esc_attr( $radius_placeholder ); ?>" name="distance" max="<?php echo absint( $rs_data['max_distance'] ); ?>" value="<?php echo absint( isset( $_GET['distance'] ) ? sanitize_text_field( $_GET['distance'] ) : $rs_data['default_distance'] ); //phpcs:ignore?>">
```

### ⚫ XSS — `templates/elementor/search-sortable/fields/types-field.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search-sortable/fields/types-field.php
+++ b/templates/elementor/search-sortable/fields/types-field.php
@@ -52 +52 @@
+                        // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr( $key ); ?>" <?php echo isset( $_GET['filters']['ad_type'] ) && trim( $_GET['filters']['ad_type'] ) == $key ? ' selected' : null; //phpcs:ignore?>><?php echo esc_html( $listing_type ); ?></option>
```

### ⚫ XSS — `templates/elementor/search/fields/location-field.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search/fields/location-field.php
+++ b/templates/elementor/search/fields/location-field.php
@@ -43 +43 @@
+            // FIX: esc_html( $_GET['geo_address'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id='rtc-geo-search' type="text" name="geo_address" autocomplete="off" value="<?php echo ! empty( $_GET['geo_address'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['geo_address'] ) ) ) : ''; //phpcs:ignore
```

### ⚫ XSS — `templates/elementor/search/fields/location-field.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search/fields/location-field.php
+++ b/templates/elementor/search/fields/location-field.php
@@ -46 +46 @@
+            // FIX: esc_html( $_GET['center_lat'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="latitude" name="center_lat" value="<?php echo ! empty( $_GET['center_lat'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['center_lat'] ) ) ) : ''; //phpcs:ignore
```

### ⚫ XSS — `templates/elementor/search/fields/location-field.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search/fields/location-field.php
+++ b/templates/elementor/search/fields/location-field.php
@@ -48 +48 @@
+            // FIX: esc_html( $_GET['center_lng'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" class="longitude" name="center_lng" value="<?php echo ! empty( $_GET['center_lng'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['center_lng'] ) ) ) : ''; //phpcs:ignore
```

### ⚫ XSS — `templates/elementor/search/fields/location-field.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search/fields/location-field.php
+++ b/templates/elementor/search/fields/location-field.php
@@ -61 +61 @@
+        // FIX: esc_html( $radius_placeholder )   /* or esc_attr / wp_kses_post depending on context */
         <input type="number" class="rtcl-form-control-range rtcl-range-slider-input rtcl-form-control" title='<?php echo esc_attr( $radius_placeholder ); ?>' placeholder="<?php echo esc_attr( $radius_placeholder ); ?>" name="distance" max="<?php echo absint( $rs_data['max_distance'] ); ?>" value="<?php echo absint( isset( $_GET['distance'] ) ? sanitize_text_field( wp_unslash( $_GET['distance'] ) ) : $rs_data['default_distance'] ); //phpcs:ignore?>">
```

### ⚫ XSS — `templates/elementor/search/fields/types-field.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/search/fields/types-field.php
+++ b/templates/elementor/search/fields/types-field.php
@@ -46 +46 @@
+                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo esc_attr( $key ); ?>" <?php echo isset( $_GET['filters']['ad_type'] ) && trim( $selected_ad_type ) == $key ? ' selected' : null; //phpcs:ignore?>><?php echo esc_html( $listing_type ); ?></option>
```

---

```
======================================
Round Summary

Target:          classified-listing-toolkits
Version:         1.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 21
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
