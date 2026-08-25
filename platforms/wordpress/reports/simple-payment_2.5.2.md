# Vulnerability Scan Report — `simple-payment` v2.5.2

- Generated: 2026-08-25 04:12:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `76eb2f543a446b47a3a0f4947f63bf49fc8d9a46213ea6818e123b4faf79b03a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 13 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟠 XSS — `addons/gravityforms/init.php:1007` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/addons/gravityforms/init.php
+++ b/addons/gravityforms/init.php
@@ -1007 +1007 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		$this->log_debug( __METHOD__ . '(): IPN request received. Starting to process => ' . print_r( $_POST, true ) );
```

### 🟠 XSS — `addons/woocommerce/init.php:442` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -442 +442 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<html><head><script type="text/javascript"> top.location.replace("' . $url . '"); </script></head><body></body</html>';
```

### 🟠 XSS — `addons/woocommerce/init.php:448` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -448 +448 @@
+// FIX: esc_html( $targets[ 1 ] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<html><head><script type="text/javascript"> ' . apply_filters( 'sp_javascript_redirect', null, $targets[ 1 ], $order, $payment ) . ' </script></head><body></body</html>';
```

### 🟠 XSS — `addons/woocommerce/init.php:455` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -455 +455 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<html><head><script type="text/javascript"> location.replace("' . $url . '"); </script></head><body></body</html>';
```

### 🟠 SQLI — `features/zapier.php:105` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/features/zapier.php
+++ b/features/zapier.php
@@ -105 +105 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $zapier )   /* never interpolate raw */
           $zapier = $wpdb->get_results( $sql , 'ARRAY_A' );
```

### 🟠 SQLI — `features/zapier.php:110` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/features/zapier.php
+++ b/features/zapier.php
@@ -110 +110 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $zapier )   /* never interpolate raw */
           $zapier = $wpdb->get_results( $sql , 'ARRAY_A' );
```

### 🟠 SQLI — `features/zapier.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/features/zapier.php
+++ b/features/zapier.php
@@ -115 +115 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $zapier )   /* never interpolate raw */
           $zapier = $wpdb->get_results( $sql , 'ARRAY_A' );
```

### 🟠 SQLI — `features/zapier.php:120` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/features/zapier.php
+++ b/features/zapier.php
@@ -120 +120 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $zapier )   /* never interpolate raw */
           $zapier = $wpdb->get_results( $sql , 'ARRAY_A' );
```

### 🟡 XSS — `admin/transaction-log.php:20` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/transaction-log.php
+++ b/admin/transaction-log.php
@@ -20 +20 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="transaction-item item-' . $key . '"><strong>' . esc_html( ucfirst( $key ) ) . ':</strong> ' . ( !is_array( $value ) ? esc_html( $value ) : '<pre class="json">' . json_encode( $value ) . '</pre>' ) . '</div>';
```

### 🟡 XSS — `simple-payment-plugin.php:566` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/simple-payment-plugin.php
+++ b/simple-payment-plugin.php
@@ -566 +566 @@
+// FIX: esc_html( $engine )   /* or esc_attr / wp_kses_post depending on context */
 echo self::param( strtolower( $engine ) . '.css' );
```

### 🟡 SSRF — `updater.php:521` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/updater.php
+++ b/updater.php
@@ -521 +521 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `updater.php:528` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/updater.php
+++ b/updater.php
@@ -528 +528 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 AUTH_BYPASS — `addons/woocommerce/init.php:38` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [interprocedural (param $transaction/$user_id)]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -38 +38 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 if ( $_sp_woocommerce_save_token == $token ) return( null );
```

### 🟢 OPEN_REDIRECT — `addons/woocommerce/init.php:456` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -456 +456 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 else wp_redirect( $url, 303 );
```

### ⚪ XSS — `addons/woocommerce/init.php:389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -389 +389 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             print $this->SPWP->checkout( $params);
```

### ⚪ OPEN_REDIRECT — `simple-payment-plugin.php:1098` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/simple-payment-plugin.php
+++ b/simple-payment-plugin.php
@@ -1098 +1098 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 					wp_redirect( $url );
```

### ⚪ OPTIONS_WRITE — `updater.php:600` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/updater.php
+++ b/updater.php
@@ -600 +600 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $cache_key, $data, 'no' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/woocommerce/init.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:checkout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sp_wc_maybe_failed_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/admin.php:535` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/admin.php:545` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/transaction-list-table.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/transaction-list-table.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `features/zapier.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $zapier reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `features/zapier.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $zapier reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `features/zapier.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $zapier reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `features/zapier.php:120` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $zapier reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `simple-payment-plugin.php:941` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/woocommerce/init.php:754` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=sp_provider_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `addons/woocommerce/init.php:755` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=sp_provider_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `features/fraud-detection.php:306` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `features/fraud-detection.php:321` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=sp_fraud_log, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `engines/woocommerce.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/engines/woocommerce.php
+++ b/engines/woocommerce.php
@@ -333 +333 @@
+    // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
     $body = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ XSS — `addons/woocommerce/init.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -102 +102 @@
+        // FIX: esc_html( $payment_id )   /* or esc_attr / wp_kses_post depending on context */
         echo '<p><strong>' . __( 'Simple Payment ID:', 'simple-payment' ) . '</strong> ' . esc_html( $payment_id ) . '</p>';
```

### ⚫ XSS — `addons/woocommerce/init.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/woocommerce/init.php
+++ b/addons/woocommerce/init.php
@@ -551 +551 @@
+                    // FIX: esc_html( $params )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script> var sp_settings = ' . json_encode( $params, true ) . '; </script>';
```

### ⚫ XSS — `admin/admin.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -414 +414 @@
+			// FIX: esc_html( $options[ 'params' ] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<p class='description'>" . wp_kses_post( $options[ 'params' ][ 'description' ] ) . "</p>";
```

### ⚫ XSS — `admin/transaction-list-table.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/transaction-list-table.php
+++ b/admin/transaction-list-table.php
@@ -52 +52 @@
+          // FIX: esc_html( $_REQUEST[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
           if ( isset( $_REQUEST[ 'page' ] ) ) echo '<input type="hidden" name="page" value="' . esc_attr( sanitize_text_field( $_REQUEST[ 'page' ] ) ) . '" />';
```

### ⚫ XSS — `admin/transaction-list-table.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/transaction-list-table.php
+++ b/admin/transaction-list-table.php
@@ -53 +53 @@
+          // FIX: esc_html( $_REQUEST[ 'status' ] )   /* or esc_attr / wp_kses_post depending on context */
           if ( isset( $_REQUEST[ 'status' ] ) ) echo '<input type="hidden" name="status" value="' . esc_attr( sanitize_text_field( $_REQUEST[ 'status' ] ) ) . '" />';
```

### ⚫ XSS — `admin/transaction-list-table.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/transaction-list-table.php
+++ b/admin/transaction-list-table.php
@@ -68 +68 @@
+          // FIX: esc_html( $_REQUEST[ 'created_from' ] )   /* or esc_attr / wp_kses_post depending on context */
           echo '<label for="from-date">Date Range:</label><input type="date" name="created_from" id="from-date" value="' . ( isset( $_REQUEST[ 'created_from' ] ) ? sanitize_text_field( $_REQUEST[ 'created_from' ] ) : '' ) . '" /><input type="date" name="created_to" id="to-date" value="' . ( isset( $_REQUEST[ 'created_to' ] ) ? sanitize_text_field( $_REQUEST[ 'created_to' ] ) : '' ) . '" />';
```

### ⚫ XSS — `features/zapier.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/zapier.php
+++ b/features/zapier.php
@@ -136 +136 @@
+    // FIX: esc_html( $zapier )   /* or esc_attr / wp_kses_post depending on context */
     print json_encode($zapier);
```

### ⚫ XSS — `templates/form-basic.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-basic.php
+++ b/templates/form-basic.php
@@ -16 +16 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-bootstrap-basic-id.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-bootstrap-basic-id.php
+++ b/templates/form-bootstrap-basic-id.php
@@ -16 +16 @@
+// FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-bootstrap-basic.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-bootstrap-basic.php
+++ b/templates/form-bootstrap-basic.php
@@ -16 +16 @@
+// FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-bootstrap.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-bootstrap.php
+++ b/templates/form-bootstrap.php
@@ -14 +14 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-cardcom-example.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-cardcom-example.php
+++ b/templates/form-cardcom-example.php
@@ -14 +14 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-donation.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-donation.php
+++ b/templates/form-donation.php
@@ -12 +12 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-experimental.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-experimental.php
+++ b/templates/form-experimental.php
@@ -14 +14 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ XSS — `templates/form-legacy.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/form-legacy.php
+++ b/templates/form-legacy.php
@@ -15 +15 @@
+  // FIX: esc_html( $_REQUEST[ 'message' ] )   /* or esc_attr / wp_kses_post depending on context */
   <?php if ( isset( $_REQUEST[ 'message' ] ) && $message = $SPWP::get_message( $_REQUEST[ 'message' ] ) ) { ?><div class="alert alert-warning" role="alert"><?php echo esc_html( $message ); ?></div><?php } ?>
```

### ⚫ OPTIONS_WRITE — `updater.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/updater.php
+++ b/updater.php
@@ -542 +542 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			delete_option( md5( 'edd_plugin_' . sanitize_key( $_REQUEST[ 'plugin' ] ) . '_' . $this->beta . '_version_info' ) );
```

---

```
======================================
Round Summary

Target:          simple-payment
Version:         2.5.2
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      31  FalsePositives(x-verified): 17
Root Cause:      $this->log_debug( __METHOD__ . '(): IPN request received. Starting to process =>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
