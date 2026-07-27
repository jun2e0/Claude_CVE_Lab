# Vulnerability Scan Report — `funnel-builder` v3.15.0.9

- Generated: 2026-07-27 02:06:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8b1eb7a9bfa4607c102d80ccf60a77acda8e4580ec1f5a839471f47dd3cf29fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 XSS — `woofunnels/views/woofunnels-tabs-logs.phtml:99` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woofunnels/views/woofunnels-tabs-logs.phtml
+++ b/woofunnels/views/woofunnels-tabs-logs.phtml
@@ -99 +99 @@
+// FIX: esc_html( $file_content )   /* or esc_attr / wp_kses_post depending on context */
 <pre style="font-family: monospace;white-space: pre-wrap;word-wrap: break-word; font-size: 13px;"><?php echo trim( $file_content ); ?></pre>
```

### 🟢 OPEN_REDIRECT — `modules/thankyou-pages/class-wffn-thank-you-wc-pages.php:1093` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/modules/thankyou-pages/class-wffn-thank-you-wc-pages.php
+++ b/modules/thankyou-pages/class-wffn-thank-you-wc-pages.php
@@ -1093 +1093 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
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

### ⚪ RCE — `admin/rest-api/class-wffn-rest-user-preferences.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/rest-api/class-wffn-rest-user-preferences.php
+++ b/admin/rest-api/class-wffn-rest-user-preferences.php
@@ -127 +127 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 			return call_user_func( array( $this, $action ), $request );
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

### ⚫ LFI — `modules/checkouts/builder/gutenberg/class-wfacp-gutenberg.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/checkouts/builder/gutenberg/class-wfacp-gutenberg.php
+++ b/modules/checkouts/builder/gutenberg/class-wfacp-gutenberg.php
@@ -96 +96 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = file_get_contents( 'php://input' ); // phpcs:ignore
```

### ⚫ LFI — `modules/checkouts/includes/class-wfacp-ajax-controller.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/checkouts/includes/class-wfacp-ajax-controller.php
+++ b/modules/checkouts/includes/class-wfacp-ajax-controller.php
@@ -596 +596 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = file_get_contents( 'php://input' );
```

### ⚫ LFI — `modules/checkouts/builder/oxygen/class-wfacp-html-block-oxy.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/checkouts/builder/oxygen/class-wfacp-html-block-oxy.php
+++ b/modules/checkouts/builder/oxygen/class-wfacp-html-block-oxy.php
@@ -314 +314 @@
+			// FIX: use an allowlist; validate_file($component_json) and restrict to a known base dir
 			$component_json      = file_get_contents( 'php://input' );//phpcs:ignore
```

### ⚫ SQLI — `admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php:439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php
+++ b/admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php
@@ -439 +439 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $sess_ids )   /* never interpolate raw */
 			$sess_ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT sess_id FROM {$wpdb->prefix}wfocu_event WHERE object_id = %d AND action_type_id = 4", $fid ) );
```

### ⚫ SQLI — `admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php
+++ b/admin/rest-api/class-wffn-rest-api-dashboard-endpoint.php
@@ -522 +522 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 			$results = $wpdb->get_col( $wpdb->prepare( "SELECT iid FROM {$wpdb->prefix}wfob_stats WHERE bid = %d", $bid ) );
```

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

Target:          funnel-builder
Version:         3.15.0.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      <pre style="font-family: monospace;white-space: pre-wrap;word-wrap: break-word; 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
