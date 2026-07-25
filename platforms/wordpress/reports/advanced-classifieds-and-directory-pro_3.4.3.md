# Vulnerability Scan Report — `advanced-classifieds-and-directory-pro` v3.4.3

- Generated: 2026-07-25 03:02:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `1f423f7a94794510e8fb673f340f84a0a481f1c19d0965628f1d406de04ede56`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 22 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `public/public.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/public/public.php
+++ b/public/public.php
@@ -226 +226 @@
+			// FIX: strip CR/LF and sanitize before header( $seed )
 			setcookie( 'acadp_rand_seed', $seed, time() + DAY_IN_SECONDS, $cookie_path, $cookie_domain );
```

### 🟢 XSS — `admin/listings.php:695` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/listings.php
+++ b/admin/listings.php
@@ -695 +695 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo '&nbsp;&nbsp;&nbsp;&nbsp;' . ( $value == 1 ? '&#x2713;' : '&#x2717;' );
```

### ⚪ XSS — `public/templates/deprecated/search/acadp-public-custom-fields-inline-display.php:209` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-custom-fields-inline-display.php
+++ b/public/templates/deprecated/search/acadp-public-custom-fields-inline-display.php
@@ -209 +209 @@
+			// FIX: esc_html( $field_input )   /* or esc_attr / wp_kses_post depending on context */
 			echo apply_filters( 'acadp_custom_field_input', $field_input, $post, $value, 'search-form-inline' );
```

### ⚪ XSS — `public/templates/deprecated/search/acadp-public-custom-fields-vertical-display.php:206` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-custom-fields-vertical-display.php
+++ b/public/templates/deprecated/search/acadp-public-custom-fields-vertical-display.php
@@ -206 +206 @@
+			// FIX: esc_html( $field_input )   /* or esc_attr / wp_kses_post depending on context */
 			echo apply_filters( 'acadp_custom_field_input', $field_input, $post, $value, 'search-form-vertical' );
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `public/payments.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/payments.php
+++ b/public/payments.php
@@ -111 +111 @@
-			echo acadp_format_payment_amount( sanitize_text_field( $_POST['amount'] ) );					
+			// FIX: esc_html( $_POST['amount'] )   /* or esc_attr / wp_kses_post depending on context */
+			echo acadp_format_payment_amount( sanitize_text_field( $_POST['amount'] ) );
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-inline-display.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
@@ -20 +20 @@
+        	// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
         	<input type="hidden" name="lang" value="<?php echo esc_attr( $_GET['lang'] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-inline-display.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
@@ -26 +26 @@
+					// FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="q" class="form-control" placeholder="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" aria-label="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['q'] ) ) echo esc_attr( $_GET['q'] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-inline-display.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
@@ -83 +83 @@
+  							// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
   							<input type="text" name="price[0]" class="form-control" placeholder="<?php esc_attr_e( 'min', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][0] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-inline-display.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-inline-display.php
@@ -86 +86 @@
+            				// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
             				<input type="text" name="price[1]" class="form-control" placeholder="<?php esc_attr_e( 'max', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][1] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-vertical-display.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
@@ -20 +20 @@
+        	// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
         	<input type="hidden" name="lang" value="<?php echo esc_attr( $_GET['lang'] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-vertical-display.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
@@ -25 +25 @@
+				// FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="q" class="form-control" placeholder="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" aria-label="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['q'] ) ) echo esc_attr( $_GET['q'] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-vertical-display.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
@@ -82 +82 @@
+  						// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
   						<input type="text" name="price[0]" class="form-control" placeholder="<?php esc_attr_e( 'min', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][0] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/search/acadp-public-search-form-vertical-display.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
+++ b/public/templates/deprecated/search/acadp-public-search-form-vertical-display.php
@@ -85 +85 @@
+            			// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
             			<input type="text" name="price[1]" class="form-control" placeholder="<?php esc_attr_e( 'max', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][1] ); ?>">
```

### ⚫ XSS — `public/templates/deprecated/user/acadp-public-manage-listings-display.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/deprecated/user/acadp-public-manage-listings-display.php
+++ b/public/templates/deprecated/user/acadp-public-manage-listings-display.php
@@ -26 +26 @@
+    				// FIX: esc_html( $search_query )   /* or esc_attr / wp_kses_post depending on context */
     				<input type="text" name="u" class="form-control" placeholder="<?php esc_attr_e( "Search by title", 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php echo esc_attr( $search_query ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-inline.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-inline.php
+++ b/public/templates/search-form/search-form-inline.php
@@ -25 +25 @@
+        	// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
         	<input type="hidden" name="lang" value="<?php echo esc_attr( $_GET['lang'] ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-inline.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-inline.php
+++ b/public/templates/search-form/search-form-inline.php
@@ -32 +32 @@
+						// FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="q" class="acadp-form-control acadp-form-input" placeholder="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" aria-label="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['q'] ) ) echo esc_attr( $_GET['q'] ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-inline.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-inline.php
+++ b/public/templates/search-form/search-form-inline.php
@@ -91 +91 @@
+					// FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="q" class="acadp-form-control acadp-form-input" placeholder="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" aria-label="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['q'] ) ) echo esc_attr( $_GET['q'] ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-inline.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-inline.php
+++ b/public/templates/search-form/search-form-inline.php
@@ -150 +150 @@
+							// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" name="price[0]" class="acadp-form-control acadp-form-input acadp-w-1/2" placeholder="<?php esc_attr_e( 'min', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][0] ); ?>">
```

### ⚫ XSS — `public/templates/search-form/search-form-inline.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-inline.php
+++ b/public/templates/search-form/search-form-inline.php
@@ -151 +151 @@
+							// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" name="price[1]" class="acadp-form-control acadp-form-input acadp-w-1/2" placeholder="<?php esc_attr_e( 'max', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][1] ); ?>">
```

### ⚫ XSS — `public/templates/search-form/search-form-vertical.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-vertical.php
+++ b/public/templates/search-form/search-form-vertical.php
@@ -20 +20 @@
+        	// FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
         	<input type="hidden" name="lang" value="<?php echo esc_attr( $_GET['lang'] ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-vertical.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-vertical.php
+++ b/public/templates/search-form/search-form-vertical.php
@@ -25 +25 @@
+				// FIX: esc_html( $_GET['q'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="q" class="acadp-form-control acadp-form-input" placeholder="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" aria-label="<?php esc_attr_e( 'Enter your keyword here', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['q'] ) ) echo esc_attr( $_GET['q'] ); ?>" />
```

### ⚫ XSS — `public/templates/search-form/search-form-vertical.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-vertical.php
+++ b/public/templates/search-form/search-form-vertical.php
@@ -89 +89 @@
+        			// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
         			<input type="text" name="price[0]" class="acadp-form-control acadp-form-input acadp-w-1/2" placeholder="<?php esc_attr_e( 'min', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][0] ); ?>">
```

### ⚫ XSS — `public/templates/search-form/search-form-vertical.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form/search-form-vertical.php
+++ b/public/templates/search-form/search-form-vertical.php
@@ -90 +90 @@
+           			// FIX: esc_html( $_GET['price'] )   /* or esc_attr / wp_kses_post depending on context */
            			<input type="text" name="price[1]" class="acadp-form-control acadp-form-input acadp-w-1/2" placeholder="<?php esc_attr_e( 'max', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php if ( isset( $_GET['price'] ) ) echo esc_attr( $_GET['price'][1] ); ?>">
```

### ⚫ XSS — `public/templates/user/manage-listings.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/user/manage-listings.php
+++ b/public/templates/user/manage-listings.php
@@ -29 +29 @@
+					// FIX: esc_html( $search_query )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="u" class="acadp-form-control acadp-form-input" placeholder="<?php esc_attr_e( 'Search by title', 'advanced-classifieds-and-directory-pro' ); ?>" value="<?php echo esc_attr( $search_query ); ?>" />
```

---

```
======================================
Round Summary

Target:          advanced-classifieds-and-directory-pro
Version:         3.4.3
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 22
Root Cause:      setcookie( 'acadp_rand_seed', $seed, time() + DAY_IN_SECONDS, $cookie_path, $coo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
