# Vulnerability Scan Report — `woolentor-addons` v3.4.5

- Generated: 2026-07-24 13:25:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `783ac9263bd2f8c37b09e50b092bb5c5111c5ddbf952054c9c8c411dd04423c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/addons/wl_product_filter.php:1031` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -1031 +1031 @@
+                                                        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                                         echo sprintf('<li class="%5$s">%1$s<a rel="nofollow" href="%2$s">%3$s <span>(%4$s)</span></a></li>', $list_icon, $clink['link'], $loterm->name, $loterm->count, $clink['class'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `includes/addons/wl_product_horizontal_filter.php:1100` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_horizontal_filter.php
+++ b/includes/addons/wl_product_horizontal_filter.php
@@ -1100 +1100 @@
+                                                                // FIX: esc_html( $filter_item['wl_filter_placeholder'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                 if( !empty( $filter_item['wl_filter_placeholder'] ) && empty( $cmin_price ) ){echo '<option></option>';}
```

### ⚪ XSS — `includes/addons/wl_product_horizontal_filter.php:1172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_horizontal_filter.php
+++ b/includes/addons/wl_product_horizontal_filter.php
@@ -1172 +1172 @@
+                                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                                             echo sprintf('<option value="%1$s" %3$s>%2$s</option>', $link['link'], $term->name, selected( $selected, 1, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/wishlist/includes/classes/Ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wishsuite_quick_variation_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler variation_form_html() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wishSuite_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/currency-switcher/includes/classes/Frontend.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woolentor_save_current_currency`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_current_currency() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['woolentor_cs_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/currency-switcher/includes/classes/Frontend.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woolentor_save_current_currency`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_current_currency() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/addons/wl_product_filter.php:995` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -995 +995 @@
+                                // FIX: esc_html( $wlsort )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="&wlsort=ASC" <?php selected( 'ASC', $wlsort, true ); ?> ><?php echo esc_html__( $sort_by_asc_lavel, 'woolentor' ); ?></option>
```

### ⚫ XSS — `includes/addons/wl_product_filter.php:996` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -996 +996 @@
+                                // FIX: esc_html( $wlsort )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="&wlsort=DESC" <?php selected( 'DESC', $wlsort, true ); ?> ><?php echo esc_html__( $sort_by_desc_lavel, 'woolentor' ); ?></option>
```

### ⚫ XSS — `includes/addons/wl_product_filter.php:1008` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -1008 +1008 @@
+                                        // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                         echo '<option value="&wlorder_by='.esc_attr( $key ).'" '.selected( $key, $wlorder_by, false ).'>'.esc_html__( $opt_data, 'woolentor' ).'</option>';
```

### ⚫ XSS — `includes/addons/wl_product_filter.php:1024` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -1024 +1024 @@
+                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                             echo sprintf('%1$s<a rel="nofollow" href="%2$s">%3$s <span>(%4$s)</span></a>', $list_icon, esc_url($link['link']), $term->name, $term->count ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `includes/addons/wl_product_filter.php:1046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_filter.php
+++ b/includes/addons/wl_product_filter.php
@@ -1046 +1046 @@
+                                        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                         echo sprintf('<li class="%5$s">%4$s<a rel="nofollow" href="%1$s">%2$s <span>(%3$s)</span></a></li>', esc_url($link['link']), $term->name, $term->count, $list_icon, esc_attr($link['class']) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `includes/addons/wl_product_horizontal_filter.php:1034` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_horizontal_filter.php
+++ b/includes/addons/wl_product_horizontal_filter.php
@@ -1034 +1034 @@
+                                                        // FIX: esc_html( $wlsort )   /* or esc_attr / wp_kses_post depending on context */
                                                         <option value="&wlsort=ASC" <?php selected( 'ASC', $wlsort, true ); ?> ><?php echo esc_html__( $sort_by_asc_lavel, 'woolentor' ); ?></option>
```

### ⚫ XSS — `includes/addons/wl_product_horizontal_filter.php:1035` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_horizontal_filter.php
+++ b/includes/addons/wl_product_horizontal_filter.php
@@ -1035 +1035 @@
+                                                        // FIX: esc_html( $wlsort )   /* or esc_attr / wp_kses_post depending on context */
                                                         <option value="&wlsort=DESC" <?php selected( 'DESC', $wlsort, true ); ?> ><?php echo esc_html__( $sort_by_desc_lavel, 'woolentor' ); ?></option>
```

### ⚫ XSS — `includes/addons/wl_product_horizontal_filter.php:1052` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/wl_product_horizontal_filter.php
+++ b/includes/addons/wl_product_horizontal_filter.php
@@ -1052 +1052 @@
+                                                                // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                                                 echo '<option value="&wlorder_by='.esc_attr( $key ).'" '.selected( $key, $wlorder_by, false ).'>'.esc_html__( $opt_data, 'woolentor' ).'</option>';
```

### ⚫ DESERIALIZE — `includes/helper-function.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helper-function.php
+++ b/includes/helper-function.php
@@ -456 +456 @@
+    // FIX: json_decode($products_list) OR unserialize($products_list, ['allowed_classes' => false])
     $products_list  = isset( $_COOKIE[$cookie_name] ) ? unserialize( $_COOKIE[ $cookie_name ], ['allowed_classes' => false] ) : [];
```

### ⚫ DESERIALIZE — `includes/helper-function.php:508` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helper-function.php
+++ b/includes/helper-function.php
@@ -508 +508 @@
+        // FIX: json_decode($products_list) OR unserialize($products_list, ['allowed_classes' => false])
         $products_list = isset( $_COOKIE[$cookie_name] ) ? unserialize( $_COOKIE[ $cookie_name ], ['allowed_classes' => false] ) : [];
```

---

```
======================================
Round Summary

Target:          woolentor-addons
Version:         3.4.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 10
Root Cause:      echo sprintf('<li class="%5$s">%1$s<a rel="nofollow" href="%2$s">%3$s <span>(%4$
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
