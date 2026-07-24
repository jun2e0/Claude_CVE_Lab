# Vulnerability Scan Report — `wp-marketing-automations` v3.8.3

- Generated: 2026-07-24 07:25:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9d990c7c1a55c5e69fd4a202f2702fc14837f5c632140e43f2250160cff7aec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/abstracts/class-bwfan-ajax-controller.php:34` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/class-bwfan-ajax-controller.php
+++ b/includes/abstracts/class-bwfan-ajax-controller.php
@@ -34 +34 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $items ) + allowlist
 		$items = call_user_func( $callback, sanitize_text_field( $_POST['search_term']['term'] ) );//phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
```

### 🟠 OPEN_REDIRECT — `includes/class-bwfan-email-conversations.php:964` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-email-conversations.php
+++ b/includes/class-bwfan-email-conversations.php
@@ -964 +964 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $home_url, home_url() ) )
 						BWFAN_Common::wp_redirect( $home_url );
```

### 🟢 XSS — `includes/class-bwfan-common.php:2875` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-common.php
+++ b/includes/class-bwfan-common.php
@@ -2875 +2875 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 BWFAN_Core()->logger->log( print_r( $data, true ), $file ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions
```

### 🟢 OPEN_REDIRECT — `includes/class-bwfan-email-conversations.php:940` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-email-conversations.php
+++ b/includes/class-bwfan-email-conversations.php
@@ -940 +940 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 BWFAN_Common::wp_redirect( $link );
```

### 🟢 OPEN_REDIRECT — `includes/class-bwfan-email-conversations.php:947` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-email-conversations.php
+++ b/includes/class-bwfan-email-conversations.php
@@ -947 +947 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 BWFAN_Common::wp_redirect( $link );
```

### 🟢 OPEN_REDIRECT — `includes/class-bwfan-email-conversations.php:970` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-email-conversations.php
+++ b/includes/class-bwfan-email-conversations.php
@@ -970 +970 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 BWFAN_Common::wp_redirect( $link );
```

### 🟢 OPEN_REDIRECT — `includes/class-bwfan-email-conversations.php:981` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-bwfan-email-conversations.php
+++ b/includes/class-bwfan-email-conversations.php
@@ -981 +981 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 BWFAN_Common::wp_redirect( $link );
```

### 🟢 RCE — `woofunnels/compatibilities/class-bwf-plugin-compatibilities.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $from/$price)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/woofunnels/compatibilities/class-bwf-plugin-compatibilities.php
+++ b/woofunnels/compatibilities/class-bwf-plugin-compatibilities.php
@@ -60 +60 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $plugins_class ) + allowlist
 return call_user_func( array( $plugins_class, 'get_fixed_currency_price_reverse' ), $price, $from, $to );
```

### 🟢 RCE — `woofunnels/compatibilities/class-bwf-wc-compatibility.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $order)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/woofunnels/compatibilities/class-bwf-wc-compatibility.php
+++ b/woofunnels/compatibilities/class-bwf-wc-compatibility.php
@@ -173 +173 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $order ) + allowlist
 return call_user_func( array( $order, 'get_' . $key ) );
```

### 🟢 XSS — `woofunnels/contact/class-woofunnels-db-updater.php:637` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/woofunnels/contact/class-woofunnels-db-updater.php
+++ b/woofunnels/contact/class-woofunnels-db-updater.php
@@ -637 +637 @@
+// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 BWF_Logger::get_instance()->log( print_r( $log, true ), 'fka-event-endpoint-check', 'autonami' );
```

### ⚪ XSS — `includes/native-connectors/cf7/events/class-bwfan-cf7-form-submit.php:401` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/native-connectors/cf7/events/class-bwfan-cf7-form-submit.php
+++ b/includes/native-connectors/cf7/events/class-bwfan-cf7-form-submit.php
@@ -401 +401 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo is_array( $value ) ? implode( ', ', $value ) : $value; //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### ⚪ SQLI — `woofunnels/includes/class-bwf-ecomm-tracking-common.php:1024` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/woofunnels/includes/class-bwf-ecomm-tracking-common.php
+++ b/woofunnels/includes/class-bwf-ecomm-tracking-common.php
@@ -1024 +1024 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $get_data )   /* never interpolate raw */
 			$get_data = $wpdb->get_row( $query, ARRAY_A ); //phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL
```

## Cross-verified false positives

### ⚫ SQLI — `woofunnels/includes/class-bwf-ecomm-tracking-common.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woofunnels/includes/class-bwf-ecomm-tracking-common.php
+++ b/woofunnels/includes/class-bwf-ecomm-tracking-common.php
@@ -341 +341 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $get_data )   /* never interpolate raw */
 				$get_data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}{$this->conv_table} WHERE type = %d AND source = %d", 2, $parent_order->get_id() ), ARRAY_A ); //phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

---

```
======================================
Round Summary

Target:          wp-marketing-automations
Version:         3.8.3
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      $items = call_user_func( $callback, sanitize_text_field( $_POST['search_term']['
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
