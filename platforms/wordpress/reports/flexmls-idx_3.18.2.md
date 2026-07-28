# Vulnerability Scan Report — `flexmls-idx` v3.18.2

- Generated: 2026-07-28 11:20:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fdef6e80b76cb5faaab48d610aa4f7d97a1f7958b92aa84366834f61b0e72b65`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `SparkAPI/OAuth.php:60` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/SparkAPI/OAuth.php
+++ b/SparkAPI/OAuth.php
@@ -60 +60 @@
+					// FIX: esc_html( $state )   /* or esc_attr / wp_kses_post depending on context */
 					exit( '<meta http-equiv="refresh" content="0; url=' . $state . '">' );
```

### 🟠 HEADER_INJECTION — `flexmls_connect.php:457` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/flexmls_connect.php
+++ b/flexmls_connect.php
@@ -457 +457 @@
+				// FIX: strip CR/LF and sanitize before header( $listings_orderby )
 				setcookie( 'spark_listings_orderby', $listings_orderby, array(
```

### 🟠 HEADER_INJECTION — `lib/oauth-api.php:430` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/lib/oauth-api.php
+++ b/lib/oauth-api.php
@@ -430 +430 @@
+			// FIX: strip CR/LF and sanitize before header( $spark_oauth )
 			setcookie( 'spark_oauth', json_encode( $spark_oauth ), array(
```

### 🟠 HEADER_INJECTION — `lib/oauth-api.php:452` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/lib/oauth-api.php
+++ b/lib/oauth-api.php
@@ -452 +452 @@
+			// FIX: strip CR/LF and sanitize before header( $spark_oauth )
 			setcookie( 'spark_oauth', json_encode( $spark_oauth ), array(
```

### 🟠 DESERIALIZE — `lib/oauth-api.php:532` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/lib/oauth-api.php
+++ b/lib/oauth-api.php
@@ -532 +532 @@
+      // FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
       return $this->Grant(unserialize( $spark_oauth[ 'refresh_token' ] ), 'refresh_token');
```

### 🟠 XSS — `pages/fmcSearch.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/pages/fmcSearch.php
+++ b/pages/fmcSearch.php
@@ -22 +22 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action='<?php echo $_SERVER['REQUEST_URI'] ?>' method='post' <?php echo $this_target ?> >
```

### 🟠 XSS — `views/fmcSearch.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/fmcSearch.php
+++ b/views/fmcSearch.php
@@ -22 +22 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action='<?php echo $_SERVER['REQUEST_URI'] ?>' method='post' <?php echo $this_target ?> role="search" aria-label="Property search form">
```

### 🟠 XSS — `views/v2/fmcSearch.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/v2/fmcSearch.php
+++ b/views/v2/fmcSearch.php
@@ -24 +24 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action='<?php echo $_SERVER['REQUEST_URI'] ?>' method='post' <?php echo $this_target ?> role="search" aria-label="Property search form">
```

### 🟡 XSS — `Admin/Settings.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Admin/Settings.php
+++ b/Admin/Settings.php
@@ -105 +105 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `views/admin-intro-support.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin-intro-support.php
+++ b/views/admin-intro-support.php
@@ -163 +163 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( '%s - <a href="%s#nginx-configuration-guidance" title="View nginx configuration guidance">nginx configuration help</a>',
```

### 🟡 XSS — `views/admin-intro-support.php:168` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin-intro-support.php
+++ b/views/admin-intro-support.php
@@ -168 +168 @@
+// FIX: esc_html( $server_software )   /* or esc_attr / wp_kses_post depending on context */
 echo $server_software;
```

### 🟢 XSS — `Admin/Settings.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Admin/Settings.php
+++ b/Admin/Settings.php
@@ -144 +144 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $template->ID; ?>" <?php selected( $template->ID, $fmc_settings[ 'neigh_template' ] ); ?>><?php
```

### 🟢 XSS — `components/my-account.php:197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/components/my-account.php
+++ b/components/my-account.php
@@ -197 +197 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->render_view('login', $view_vars);
```

### 🟢 OPEN_REDIRECT — `components/search.php:492` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/components/search.php
+++ b/components/search.php
@@ -492 +492 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $outbound_link, home_url() ) )
 header("Location: {$outbound_link}");
```

### 🟢 HEADER_INJECTION — `components/search.php:492` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/components/search.php
+++ b/components/search.php
@@ -492 +492 @@
+// FIX: strip CR/LF and sanitize before header( $outbound_link )
 header("Location: {$outbound_link}");
```

### 🟢 XSS — `flexmls_connect.php:507` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/flexmls_connect.php
+++ b/flexmls_connect.php
@@ -507 +507 @@
+// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 error_log( print_r( $log, true ) );
```

### 🟢 SSRF — `lib/flexmls-api-wp.php:418` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lib/flexmls-api-wp.php
+++ b/lib/flexmls-api-wp.php
@@ -418 +418 @@
+// FIX: wp_http_validate_url( $return ) + host allowlist before the request
 $return = wp_remote_request($full_url, $http_args);
```

### 🟢 XSS — `pages/portal-popup.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/portal-popup.php
+++ b/pages/portal-popup.php
@@ -73 +73 @@
+// FIX: esc_html( $options['portal_force'] )   /* or esc_attr / wp_kses_post depending on context */
 <input id="portal_required" type=hidden value="<?php echo $options['portal_force']; ?>" />
```

### 🟢 XSS — `pages/portal-popup.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/portal-popup.php
+++ b/pages/portal-popup.php
@@ -79 +79 @@
+// FIX: esc_html( $options["portal_text"] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $options["portal_text"]; ?>
```

### ⚪ XSS — `views/v2/fmcListingDetails.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/v2/fmcListingDetails.php
+++ b/views/v2/fmcListingDetails.php
@@ -13 +13 @@
+	// FIX: esc_html( $has_search_return )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="flexmls-actions-wrapper listing-section <?php echo $has_search_return ? 'has-return-button' : ''; ?>">
```

## Cross-verified false positives

### ⚫ SSRF — `SparkAPI/Core.php:439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/SparkAPI/Core.php
+++ b/SparkAPI/Core.php
@@ -439 +439 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, array( 'headers' => $this->api_headers ) );
```

### ⚫ XSS — `pages/search-results.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/search-results.php
+++ b/pages/search-results.php
@@ -257 +257 @@
+		// FIX: esc_html( $has_map )   /* or esc_attr / wp_kses_post depending on context */
 		<div class='flexmls_connect__page_content<?php echo esc_attr( $has_map ); ?>'>
```

---

```
======================================
Round Summary

Target:          flexmls-idx
Version:         3.18.2
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 2
Root Cause:      exit( '<meta http-equiv="refresh" content="0; url=' . $state . '">' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
