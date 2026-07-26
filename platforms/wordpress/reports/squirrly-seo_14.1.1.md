# Vulnerability Scan Report — `squirrly-seo` v14.1.1

- Generated: 2026-07-26 04:37:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6e3a8df9659c16ba33bce98f40f41e50c906eb9aaa4773ed1bd250e7babdc440`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `classes/RemoteController.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $options/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/RemoteController.php
+++ b/classes/RemoteController.php
@@ -235 +235 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, $options);
```

### 🟢 SSRF — `classes/RemoteController.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $options/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/RemoteController.php
+++ b/classes/RemoteController.php
@@ -241 +241 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $options);
```

### 🟢 XSS — `controllers/Api.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/Api.php
+++ b/controllers/Api.php
@@ -127 +127 @@
+// FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
 'echo' => $echo,
```

### 🟢 OPEN_REDIRECT — `models/services/Redirects.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/models/services/Redirects.php
+++ b/models/services/Redirects.php
@@ -88 +88 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $permalink, home_url() ) )
 header( 'Location: ' . $permalink, true, 301 );
```

### 🟢 HEADER_INJECTION — `models/services/Redirects.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/models/services/Redirects.php
+++ b/models/services/Redirects.php
@@ -88 +88 @@
+// FIX: strip CR/LF and sanitize before header( $permalink )
 header( 'Location: ' . $permalink, true, 301 );
```

### ⚪ LFI — `controllers/Research.php:589` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/Research.php
+++ b/controllers/Research.php
@@ -589 +589 @@
+					// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 					$fp = fopen( _SQ_CACHE_DIR_ . 'file.txt', 'w' );
```

### ⚪ PATH_TRAVERSAL — `controllers/Research.php:591` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/Research.php
+++ b/controllers/Research.php
@@ -591 +591 @@
+						// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 						fwrite( $fp, $row->keyword . PHP_EOL );
```

### ⚪ LFI — `controllers/Research.php:617` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/Research.php
+++ b/controllers/Research.php
@@ -617 +617 @@
+					// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 					$fp = fopen( $_FILES['sq_upload_file']['tmp_name'], 'rb' );
```

### ⚪ LFI — `controllers/Research.php:637` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/Research.php
+++ b/controllers/Research.php
@@ -637 +637 @@
+							// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 							$fp = fopen( $_FILES['sq_upload_file']['tmp_name'], 'rb' );
```

### ⚪ LFI — `controllers/Research.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/Research.php
+++ b/controllers/Research.php
@@ -651 +651 @@
+								// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 								$fp = fopen( $_FILES['sq_upload_file']['tmp_name'], 'rb' );
```

### ⚪ LFI — `controllers/SeoSettings.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/SeoSettings.php
+++ b/controllers/SeoSettings.php
@@ -219 +219 @@
+					// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 					$fp      = fopen( $_FILES['sq_options']['tmp_name'], 'rb' );
```

### ⚪ LFI — `controllers/SeoSettings.php:291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/SeoSettings.php
+++ b/controllers/SeoSettings.php
@@ -291 +291 @@
+					// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 					$fp       = fopen( $_FILES['sq_sql']['tmp_name'], 'rb' );
```

### ⚪ XSS — `view/Blocks/Toolbar.php:114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/Blocks/Toolbar.php
+++ b/view/Blocks/Toolbar.php
@@ -114 +114 @@
+        // FIX: esc_html( $sq_assistant_collapsed )   /* or esc_attr / wp_kses_post depending on context */
         var collapsed  = <?php echo $sq_assistant_collapsed ? 'true' : 'false'; ?>;
```

## Cross-verified false positives

### ⚫ XSS — `controllers/Api.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/Api.php
+++ b/controllers/Api.php
@@ -232 +232 @@
+// FIX: esc_html( $post_ID )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array( 'error' => $post_ID->get_error_message() ) );
```

### ⚫ SQLI — `models/services/Redirects.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/services/Redirects.php
+++ b/models/services/Redirects.php
@@ -79 +79 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					if ( $row = $wpdb->get_row( $wpdb->prepare( "SELECT post_id FROM `$wpdb->postmeta` WHERE `meta_key` = %s AND `meta_value` = %s", '_sq_old_slug', $url_request ) ) ) {
```

### ⚫ SQLI — `models/services/Redirects.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/services/Redirects.php
+++ b/models/services/Redirects.php
@@ -94 +94 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 					} elseif ( $row = $wpdb->get_row( $wpdb->prepare( "SELECT id FROM `$wpdb->posts` WHERE `post_status` = %s AND `post_name` = %s", 'trash', $url_request . '__trashed' ) ) ) {
```

### ⚫ XSS — `view/Blocks/Menu.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Blocks/Menu.php
+++ b/view/Blocks/Menu.php
@@ -15 +15 @@
+    // FIX: esc_html( $menu_opened )   /* or esc_attr / wp_kses_post depending on context */
     <div class="sq_col_menu bg-primary <?php echo esc_attr( $menu_opened ? 'sq_col_menu_big' : '' ) ?>">
```

### ⚫ XSS — `view/Blocks/Menu.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Blocks/Menu.php
+++ b/view/Blocks/Menu.php
@@ -65 +65 @@
+    // FIX: esc_html( $menu_opened )   /* or esc_attr / wp_kses_post depending on context */
     <div class="sq_col_menu sq_sticky pt-3 <?php echo esc_attr( $menu_opened ? 'sq_col_menu_big' : '' ) ?>">
```

### ⚫ XSS — `view/Blocks/Menu.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Blocks/Menu.php
+++ b/view/Blocks/Menu.php
@@ -114 +114 @@
+    // FIX: esc_html( $menu_opened )   /* or esc_attr / wp_kses_post depending on context */
     <div class="sq_col_menu sq_sticky pt-3 <?php echo esc_attr( $menu_opened ? 'sq_col_menu_big' : '' ) ?>">
```

### ⚫ XSS — `view/Blocks/Menu.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Blocks/Menu.php
+++ b/view/Blocks/Menu.php
@@ -173 +173 @@
+    // FIX: esc_html( $menu_opened )   /* or esc_attr / wp_kses_post depending on context */
     <div class="sq_col_menu <?php echo esc_attr( $menu_opened ? 'sq_col_menu_big' : '' ) ?>">
```

### ⚫ XSS — `view/Research/Research.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Research/Research.php
+++ b/view/Research/Research.php
@@ -64 +64 @@
+										// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 										echo '<option value="' . esc_attr( $key ) . '" ' . ( isset( $_COOKIE['sq_country'] ) && sanitize_text_field( $_COOKIE['sq_country'] ) == $key ? 'selected="selected"' : '' ) . '>' . esc_html( $country ) . '</option>';
```

### ⚫ XSS — `view/Research/Research.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/Research/Research.php
+++ b/view/Research/Research.php
@@ -79 +79 @@
+										// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 										echo '<option value="' . esc_attr( $key ) . '" ' . ( isset( $_COOKIE['sq_language'] ) && sanitize_text_field( $_COOKIE['sq_language'] ) == $key ? 'selected="selected"' : '' ) . '>' . esc_html( $language ) . '</option>';
```

---

```
======================================
Round Summary

Target:          squirrly-seo
Version:         14.1.1
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 9
Root Cause:      $response = wp_remote_get($url, $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
