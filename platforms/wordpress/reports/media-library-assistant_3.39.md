# Vulnerability Scan Report — `media-library-assistant` v3.39

- Generated: 2026-07-30 10:30:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `415f2092d73c7fc0246a78babd77f2a49068e057c7713e2257ca433364b74c1a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 35 |
| 🟡 likely_true_positive_semgrep | 11 |
| 🟢 likely_true_positive_dataflow | 26 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 19 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:282` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -282 +282 @@
+// FIX: esc_html( $page_template_array['page'] )   /* or esc_attr / wp_kses_post depending on context */
 echo MLAData::mla_parse_template( self::$page_template_array['page'], $page_values );
```

### 🟠 OPTIONS_WRITE — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:630` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -630 +630 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$changed = MLA_Custom_Feed_Query::update_option( 'add_mlafeeds', isset( $_REQUEST[ 'mla_enable_custom_feeds' ] ) );
```

### 🟠 XSS — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:1775` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -1775 +1775 @@
+					// FIX: esc_html( $_REQUEST['mla_custom_feed_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_custom_field_status_dropdown( isset( $_REQUEST['mla_custom_feed_status'] ) ? $_REQUEST['mla_custom_feed_status'] : 'any' );
```

### 🟠 SQLI — `examples/plugins/mla-insert-fixit.php:780` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-insert-fixit.php
+++ b/examples/plugins/mla-insert-fixit.php
@@ -780 +780 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query );
```

### 🟠 SQLI — `examples/plugins/mla-insert-fixit.php:1137` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-insert-fixit.php
+++ b/examples/plugins/mla-insert-fixit.php
@@ -1137 +1137 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query );
```

### 🟠 XSS — `examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php:253` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
+++ b/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
@@ -253 +253 @@
+// FIX: esc_html( $page_template_array['page'] )   /* or esc_attr / wp_kses_post depending on context */
 echo MLAData::mla_parse_template( self::$page_template_array['page'], $page_values );
```

### 🟠 OPTIONS_WRITE — `examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php:422` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
+++ b/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
@@ -422 +422 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$changed = update_option( self::SLUG_PREFIX . '-settings', self::$_settings, false );
```

### 🟠 XSS — `examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php:195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
+++ b/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
@@ -195 +195 @@
+// FIX: esc_html( $page_template_array['page'] )   /* or esc_attr / wp_kses_post depending on context */
 echo MLAData::mla_parse_template( self::$page_template_array['page'], $page_values );
```

### 🟠 OPTIONS_WRITE — `examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php:371` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
+++ b/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
@@ -371 +371 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$changed = update_option( self::SLUG_PREFIX . '-settings', self::$_settings, false );
```

### 🟠 XSS — `examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php:233` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
+++ b/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
@@ -233 +233 @@
+// FIX: esc_html( $page_template_array['page'] )   /* or esc_attr / wp_kses_post depending on context */
 echo MLAData::mla_parse_template( self::$page_template_array['page'], $page_values );
```

### 🟠 OPTIONS_WRITE — `examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php:493` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
+++ b/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
@@ -493 +493 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$changed = update_option( self::SLUG_PREFIX . '-settings', self::$_settings, false );
```

### 🟠 XSS — `examples/themes/twentytwelve-mla/content-category-listing.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/examples/themes/twentytwelve-mla/content-category-listing.php
+++ b/examples/themes/twentytwelve-mla/content-category-listing.php
@@ -40 +40 @@
-			echo mla_taxonomy_terms_list( $attr ); 
+			// FIX: esc_html( $attr )   /* or esc_attr / wp_kses_post depending on context */
+			echo mla_taxonomy_terms_list( $attr );
```

### 🟠 XSS — `examples/themes/twentytwelve-mla/image.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/examples/themes/twentytwelve-mla/image.php
+++ b/examples/themes/twentytwelve-mla/image.php
@@ -43 +43 @@
+							// FIX: esc_html( $_REQUEST['term_slug'] )   /* or esc_attr / wp_kses_post depending on context */
 							<span class="previous-image"><?php echo do_shortcode('[mla_gallery tag=' . $_REQUEST['term_slug'] . ' order=ASC mla_output="previous_link" mla_link_text="&larr; Previous" mla_link_href={+link_url+}?term_slug={+query:tag+}]')?></span>
```

### 🟠 XSS — `examples/themes/twentytwelve-mla/image.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/examples/themes/twentytwelve-mla/image.php
+++ b/examples/themes/twentytwelve-mla/image.php
@@ -44 +44 @@
+							// FIX: esc_html( $_REQUEST['term_slug'] )   /* or esc_attr / wp_kses_post depending on context */
 							<span class="next-image"><?php echo do_shortcode('[mla_gallery tag=' . $_REQUEST['term_slug'] . ' order=ASC mla_output="next_link" mla_link_text="Next &rarr;" mla_link_href={+link_url+}?term_slug={+query:tag+}]')?></span>
```

### 🟠 HEADER_INJECTION — `includes/class-mla-file-downloader.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-file-downloader.php
+++ b/includes/class-mla-file-downloader.php
@@ -97 +97 @@
+			// FIX: strip CR/LF and sanitize before header( $args['mla_download_type'] )
 			header('Content-Type: '.$args['mla_download_type']);
```

### 🟠 LFI — `includes/class-mla-file-downloader.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-file-downloader.php
+++ b/includes/class-mla-file-downloader.php
@@ -107 +107 @@
+// FIX: use an allowlist; validate_file($file_name) and restrict to a known base dir
 readfile( $file_name );
```

### 🟠 LFI — `includes/class-mla-image-processor.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -502 +502 @@
+			// FIX: use an allowlist; validate_file($ghostscript_path) and restrict to a known base dir
 			$ghostscript_path = @file_get_contents( dirname( __FILE__ ) . '/' . 'mla-ghostscript-path.txt' );
```

### 🟠 HEADER_INJECTION — `includes/class-mla-main.php:929` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $request)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -929 +929 @@
+			// FIX: strip CR/LF and sanitize before header( $request['mla_download_type'] )
 			header('Content-Type: '.$request['mla_download_type']);
```

### 🟠 RCE — `includes/class-mla-polylang-support.php:2726` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-polylang-support.php
+++ b/includes/class-mla-polylang-support.php
@@ -2726 +2726 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 					$message = call_user_func( array( 'MLA_Polylang', $value['reset'] ), 'reset', $key, $value, $_REQUEST );
```

### 🟠 OPTIONS_WRITE — `includes/class-mla-settings.php:814` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $update_source)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -814 +814 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$message = '<br>update_option(' . $key . ")\r\n";
```

### 🟠 RCE — `includes/class-mla-settings.php:842` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $update_source)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -842 +842 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 						$message = call_user_func( array( 'MLAOptions', $definition['update'] ), 'update', $key, $definition, $_REQUEST );
```

### 🟠 RCE — `includes/class-mla-settings.php:844` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $update_source)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -844 +844 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 						$message = call_user_func( array( 'MLAOptions', $definition['update'] ), 'update', $key, $definition, $update_source );
```

### 🟠 OPTIONS_WRITE — `includes/class-mla-settings.php:856` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $update_source)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -856 +856 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$message = '<br>delete_option(' . $key . ")\r\n";
```

### 🟠 RCE — `includes/class-mla-settings.php:884` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $update_source)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -884 +884 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 						$message = call_user_func( array( 'MLAOptions', $definition['update'] ), 'delete', $key, $definition, $_REQUEST );
```

### 🟠 RCE — `includes/class-mla-settings.php:886` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $update_source)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -886 +886 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 						$message = call_user_func( array( 'MLAOptions', $definition['update'] ), 'delete', $key, $definition, $update_source );
```

### 🟠 RCE — `includes/class-mla-settings.php:1783` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -1783 +1783 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 					$message = call_user_func( array( 'MLAOptions', $value['reset'] ), 'reset', $key, $value, $_REQUEST );
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -101 +101 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			$return = exec('where gswin*c.exe');
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -102 +102 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			MLACore::mla_debug_add( __LINE__ . ' <strong>MLAShortcode_Support::mla_ghostscript_present</strong>,  exec(where gswin*c.exe) = ' . var_export( $return, true ), MLACore::MLA_DEBUG_CATEGORY_THUMBNAIL );
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -107 +107 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			$return = exec('dir /o:n/s/b "C:\Program Files\gs\*gswin*c.exe"');
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -108 +108 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			MLACore::mla_debug_add( __LINE__ . ' <strong>MLAShortcode_Support::mla_ghostscript_present</strong>,  exec(dir /o:n/s/b "C:\Program Files\gs\*gswin*c.exe") = ' . var_export( $return, true ), MLACore::MLA_DEBUG_CATEGORY_THUMBNAIL );
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -113 +113 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			$return = exec('dir /o:n/s/b "C:\Program Files (x86)\gs\*gswin32c.exe"');
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -114 +114 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 			MLACore::mla_debug_add( __LINE__ . ' <strong>MLAShortcode_Support::mla_ghostscript_present</strong>,  exec(dir /o:n/s/b "C:\Program Files (x86)\gs\*gswin32c.exe") = ' . var_export( $return, true ), MLACore::MLA_DEBUG_CATEGORY_THUMBNAIL );
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -129 +129 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 		$return = exec('which gs');
```

### 🟠 RCE — `includes/class-mla-shortcode-support.php:130` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -130 +130 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 		MLACore::mla_debug_add( __LINE__ . ' <strong>MLAShortcode_Support::mla_ghostscript_present</strong>, exec(which gs) = ' . var_export( $return, true ), MLACore::MLA_DEBUG_CATEGORY_THUMBNAIL );
```

### 🟠 RCE — `includes/class-mla-wpml-support.php:1916` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-wpml-support.php
+++ b/includes/class-mla-wpml-support.php
@@ -1916 +1916 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $message ) + allowlist
 					$message = call_user_func( array( 'MLA_WPML', $value['reset'] ), 'reset', $key, $value, $_REQUEST );
```

### 🟡 LFI — `examples/plugins/mla-gallery-download-archive.php:258` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-gallery-download-archive.php
+++ b/examples/plugins/mla-gallery-download-archive.php
@@ -258 +258 @@
+// FIX: use an allowlist; validate_file($archive_name) and restrict to a known base dir
 readfile( $archive_name );
```

### 🟡 LFI — `examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php:439` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php
+++ b/examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php
@@ -439 +439 @@
+// FIX: use an allowlist; validate_file($archive_name) and restrict to a known base dir
 readfile( $archive_name );
```

### 🟡 XSS — `examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php:454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php
+++ b/examples/plugins/mla-gallery-download-checklist/mla-gallery-download-checklist.php
@@ -454 +454 @@
+// FIX: esc_html( $mla_error )   /* or esc_attr / wp_kses_post depending on context */
 echo $mla_error;
```

### 🟡 SQLI — `examples/plugins/mla-insert-fixit.php:925` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-insert-fixit.php
+++ b/examples/plugins/mla-insert-fixit.php
@@ -925 +925 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query );
```

### 🟡 XSS — `examples/themes/twentytwelve-mla/content-tag-gallery.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/themes/twentytwelve-mla/content-tag-gallery.php
+++ b/examples/themes/twentytwelve-mla/content-tag-gallery.php
@@ -70 +70 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode( sprintf( '[mla_gallery mla_paginate_rows="%1$s" mla_output="previous_page,first" numberposts="%2$s" mla_link_class="prev page-numbers" mla_link_text="{Page {+current_page+} of {+last_page+}}"]', $count, $attr['posts_per_page'] ) ); ?>
```

### 🟡 XSS — `examples/themes/twentytwelve-mla/content-tag-gallery.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/examples/themes/twentytwelve-mla/content-tag-gallery.php
+++ b/examples/themes/twentytwelve-mla/content-tag-gallery.php
@@ -75 +75 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode( sprintf( '[mla_gallery mla_paginate_rows="%1$s" mla_output="previous_page" numberposts="%2$s" mla_link_class="prev page-numbers" mla_link_text="<span class=\'meta-nav\'>&#9668;</span> Previous"]', $count, $attr['posts_per_page'] ) ); ?>
```

### 🟡 XSS — `includes/class-mla-main.php:1851` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -1851 +1851 @@
+// FIX: esc_html( $page_content['body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $page_content['body']; // phpcs:ignore
```

### 🟡 LFI — `includes/class-mla-settings.php:2090` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -2090 +2090 @@
+// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 $settings = @file_get_contents( $filename, false );
```

### 🟡 DESERIALIZE — `includes/class-mla-settings.php:2107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings.php
+++ b/includes/class-mla-settings.php
@@ -2107 +2107 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = unserialize( $settings );
```

### 🟡 XSS — `includes/class-mla-shortcode-tag-cloud.php:507` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-tag-cloud.php
+++ b/includes/class-mla-shortcode-tag-cloud.php
@@ -507 +507 @@
+// FIX: esc_html( $cloud )   /* or esc_attr / wp_kses_post depending on context */
 echo $cloud; // phpcs:ignore
```

### 🟡 XSS — `includes/class-mla-shortcode-tag-cloud.php:602` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-tag-cloud.php
+++ b/includes/class-mla-shortcode-tag-cloud.php
@@ -602 +602 @@
+// FIX: esc_html( $cloud )   /* or esc_attr / wp_kses_post depending on context */
 echo $cloud; // phpcs:ignore
```

### 🟢 SQLI — `examples/plugins/mla-a-z-cloud-example.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-a-z-cloud-example.php
+++ b/examples/plugins/mla-a-z-cloud-example.php
@@ -294 +294 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query );
```

### 🟢 OPTIONS_WRITE — `examples/plugins/mla-item-transfer-pretty-links.php:361` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-item-transfer-pretty-links.php
+++ b/examples/plugins/mla-item-transfer-pretty-links.php
@@ -361 +361 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $success = update_option( self::SLUG_PREFIX . 'settings', $new_settings, false );
```

### 🟢 OPTIONS_WRITE — `examples/plugins/mla-jhdean-mapping-hooks-example.php:307` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-jhdean-mapping-hooks-example.php
+++ b/examples/plugins/mla-jhdean-mapping-hooks-example.php
@@ -307 +307 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $success = update_option( self::SLUG_PREFIX . 'settings', $new_settings, false );
```

### 🟢 XSS — `examples/plugins/mla-list-table-extranav-example.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-list-table-extranav-example.php
+++ b/examples/plugins/mla-list-table-extranav-example.php
@@ -118 +118 @@
+// FIX: esc_html( $users_opt )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_dropdown_users( $users_opt );
```

### 🟢 RCE — `examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
+++ b/examples/plugins/mla-parent-custom-field-mapping/mla-parent-custom-field-mapping.php
@@ -226 +226 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $page_content ) + allowlist
 $page_content = call_user_func( $handler );
```

### 🟢 RCE — `examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php:169` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
+++ b/examples/plugins/mla-random-galleries-example/mla-random-galleries-example.php
@@ -169 +169 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $page_content ) + allowlist
 $page_content = call_user_func( $handler );
```

### 🟢 XSS — `examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php:2559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php
+++ b/examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php
@@ -2559 +2559 @@
+// FIX: esc_html( $attr['echo'] )   /* or esc_attr / wp_kses_post depending on context */
 $attr['echo'] = false;
```

### 🟢 XSS — `examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php:2827` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attr)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php
+++ b/examples/plugins/mla-ui-elements-example/mla-ui-elements-example.php
@@ -2827 +2827 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 $value = trim( strtolower( $arguments['echo'] ) );
```

### 🟢 RCE — `examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php:207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
+++ b/examples/plugins/mla-usp-novo-map-example/mla-usp-novo-map-example.php
@@ -207 +207 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $page_content ) + allowlist
 $page_content = call_user_func( $handler );
```

### 🟢 OPEN_REDIRECT — `examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php:989` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php
+++ b/examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php
@@ -989 +989 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $view_args, home_url() ) )
 wp_redirect( add_query_arg( $view_args, admin_url( 'edit.php' ) ) );
```

### 🟢 OPTIONS_WRITE — `examples/plugins/smart-media-categories/admin/includes/class-smc-settings-support.php:437` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $input)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/smart-media-categories/admin/includes/class-smc-settings-support.php
+++ b/examples/plugins/smart-media-categories/admin/includes/class-smc-settings-support.php
@@ -437 +437 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'smc_automatic_options', $output );
```

### 🟢 SQLI — `examples/plugins/smart-media-categories/admin/includes/class-smc-sync-support.php:401` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $children/$parent_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/examples/plugins/smart-media-categories/admin/includes/class-smc-sync-support.php
+++ b/examples/plugins/smart-media-categories/admin/includes/class-smc-sync-support.php
@@ -401 +401 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $terms )   /* never interpolate raw */
 $terms = $wpdb->get_results( $query, OBJECT );
```

### 🟢 OPTIONS_WRITE — `examples/plugins/woofixit.php:573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/examples/plugins/woofixit.php
+++ b/examples/plugins/woofixit.php
@@ -573 +573 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $success = update_option( self::SLUG_PREFIX . 'settings', $new_settings, false );
```

### 🟢 OPTIONS_WRITE — `includes/class-mla-core.php:907` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $newvalue/$option)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-core.php
+++ b/includes/class-mla-core.php
@@ -907 +907 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( MLA_OPTION_PREFIX . $option, $newvalue, $autoload );
```

### 🟢 PATH_TRAVERSAL — `includes/class-mla-core.php:1999` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-core.php
+++ b/includes/class-mla-core.php
@@ -1999 +1999 @@
+// FIX: sanitize_file_name( basename( $file_handle ) ) + base-dir containment check
 @fwrite( $file_handle, sprintf( '[%1$s] %2$s%3$s', gmdate( 'd-M-Y H:i:s' ), $message, "\n" ) );
```

### 🟢 DESERIALIZE — `includes/class-mla-data.php:5126` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $post_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-data.php
+++ b/includes/class-mla-data.php
@@ -5126 +5126 @@
+// FIX: json_decode($old_meta_value) OR unserialize($old_meta_value, ['allowed_classes' => false])
 $old_meta_value = maybe_unserialize( current( $old_meta_value ) );
```

### 🟢 PATH_TRAVERSAL — `includes/class-mla-data.php:5651` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $post_data/$post_id/$updates)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-data.php
+++ b/includes/class-mla-data.php
@@ -5651 +5651 @@
+// FIX: sanitize_file_name( basename( $mfrh_core ) ) + base-dir containment check
 $mfrh_core->rename( $post_id );
```

### 🟢 HEADER_INJECTION — `includes/class-mla-file-downloader.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-file-downloader.php
+++ b/includes/class-mla-file-downloader.php
@@ -104 +104 @@
+// FIX: strip CR/LF and sanitize before header( $file_name )
 header('Content-Length: '.filesize( $file_name ));	// provide file size
```

### 🟢 LFI — `includes/class-mla-main.php:936` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $request)]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -936 +936 @@
+// FIX: use an allowlist; validate_file($file_name) and restrict to a known base dir
 readfile( $file_name );
```

### 🟢 PATH_TRAVERSAL — `includes/class-mla-main.php:940` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $request)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -940 +940 @@
+// FIX: sanitize_file_name( basename( $file_name ) ) + base-dir containment check
 @unlink( $file_name );
```

### 🟢 FILE_DELETE — `includes/class-mla-main.php:940` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $request)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -940 +940 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $file_name );
```

### 🟢 HEADER_INJECTION — `includes/class-mla-media-modal-ajax.php:851` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-media-modal-ajax.php
+++ b/includes/class-mla-media-modal-ajax.php
@@ -851 +851 @@
+// FIX: strip CR/LF and sanitize before header( $total_posts )
 header( 'X-WP-Total: ' . (int) $total_posts );
```

### 🟢 FILE_UPLOAD — `includes/class-mla-polylang-support.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $new_language); second-order stored->read]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-polylang-support.php
+++ b/includes/class-mla-polylang-support.php
@@ -215 +215 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $new_id = wp_insert_attachment( $post );
```

### 🟢 XSS — `includes/class-mla-shortcode-archive-list.php:1366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-archive-list.php
+++ b/includes/class-mla-shortcode-archive-list.php
@@ -1366 +1366 @@
+// FIX: esc_html( $attr['echo'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( isset( $attr['echo'] ) ) {
```

### 🟢 XSS — `includes/class-mla-shortcode-archive-list.php:1700` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attr)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-archive-list.php
+++ b/includes/class-mla-shortcode-archive-list.php
@@ -1700 +1700 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 $value = trim( strtolower( $arguments['echo'] ) );
```

### 🟢 XSS — `includes/class-mla-shortcode-archive-list.php:1928` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attr)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-archive-list.php
+++ b/includes/class-mla-shortcode-archive-list.php
@@ -1928 +1928 @@
+// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 echo $list; // phpcs:ignore
```

### 🔵 RCE — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -254 +254 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $page_content ) + allowlist
 				$page_content = call_user_func( $handler );
```

### 🔵 RCE — `examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php:886` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches extract, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php
+++ b/examples/plugins/smart-media-categories/admin/class-smart-media-categories-admin.php
@@ -886 +886 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $parent_id ) + allowlist
 			extract( SMC_Sync_Support::sync_terms( $parent_id, $_REQUEST['children'], $_REQUEST['tax_input'], $_REQUEST['tax_action'] ) );
```

### 🔵 XSS — `examples/plugins/woofixit.php:1408` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/woofixit.php
+++ b/examples/plugins/woofixit.php
@@ -1408 +1408 @@
+		// FIX: esc_html( $first_product )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t\t" . '        <input name="' . self::SLUG_PREFIX . self::INPUT_FIRST_PRODUCT . '" type="text" size="5" value="' . self::$first_product . '">' . "\n";
```

### 🔵 XSS — `examples/plugins/woofixit.php:1412` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/woofixit.php
+++ b/examples/plugins/woofixit.php
@@ -1412 +1412 @@
+		// FIX: esc_html( $last_product )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t\t" . '        <input name="' . self::SLUG_PREFIX . self::INPUT_LAST_PRODUCT . '" type="text" size="5" value="' . self::$last_product . '">' . "\n";
```

### ⚪ XSS — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:1352` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -1352 +1352 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		return sprintf( 'column_default: %1$s, %2$s', $column_name, print_r( $item, true ) );
```

### ⚪ XSS — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:1851` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -1851 +1851 @@
+		// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<tr id="custom_feed-' . $item->post_ID . '"' . $row_class . '>';
```

### ⚪ XSS — `examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php:1852` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
+++ b/examples/plugins/mla-custom-feed-example/mla-custom-feed-example.php
@@ -1852 +1852 @@
+		// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 		echo parent::single_row_columns( $item );
```

### ⚪ RCE — `includes/class-mla-image-processor.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -123 +123 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $ghostscript_path ) + allowlist
 				$ghostscript_path = exec('where gswin*c.exe');
```

### ⚪ RCE — `includes/class-mla-image-processor.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -128 +128 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $ghostscript_path ) + allowlist
 				$ghostscript_path = exec('dir /o:n/s/b "C:\Program Files\gs\*gswin*c.exe"');
```

### ⚪ RCE — `includes/class-mla-image-processor.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -133 +133 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $ghostscript_path ) + allowlist
 				$ghostscript_path = exec('dir /o:n/s/b "C:\Program Files (x86)\gs\*gswin32c.exe"');
```

### ⚪ RCE — `includes/class-mla-image-processor.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -151 +151 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $ghostscript_path ) + allowlist
 			$ghostscript_path = exec('which gs');
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-mla-settings-iptc-exif-tab.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-iptc-exif-tab.php
+++ b/includes/class-mla-settings-iptc-exif-tab.php
@@ -72 +72 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 			$total_items = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE `post_type` = 'attachment' AND `post_status` = 'inherit' AND ( `post_mime_type` LIKE 'image/%' OR `post_mime_type` LIKE 'application/%pdf%' )" ); // phpcs:ignore
```

### ⚫ SQLI — `examples/plugins/mla-custom-view-example.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-custom-view-example.php
+++ b/examples/plugins/mla-custom-view-example.php
@@ -108 +108 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 			$items = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} AS item INNER JOIN {$wpdb->posts} AS parent ON item.post_parent = parent.ID WHERE item.post_parent > 0 AND item.post_type = 'attachment' AND item.post_status = 'inherit' AND parent.post_status IN ( 'draft', 'future', 'pending', 'trash' )" );
```

### ⚫ SQLI — `examples/plugins/mla-not-featured-view-example.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/examples/plugins/mla-not-featured-view-example.php
+++ b/examples/plugins/mla-not-featured-view-example.php
@@ -119 +119 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 			$items = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} AS item LEFT JOIN ( SELECT DISTINCT sub.meta_value FROM {$wpdb->postmeta} AS sub WHERE ( sub.meta_key = '_thumbnail_id' ) ) AS meta ON item.ID = meta.meta_value WHERE meta.meta_value IS NULL AND item.post_type = 'attachment' AND item.post_status = 'inherit'" );
```

### ⚫ XSS — `includes/class-mla-edit-media.php:1097` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-edit-media.php
+++ b/includes/class-mla-edit-media.php
@@ -1097 +1097 @@
+			// FIX: esc_html( $_REQUEST['mla_source'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input name="mla_source" type="hidden" id="mla_source" value="' . esc_html( sanitize_text_field( wp_unslash( $_REQUEST['mla_source'] ) ) ) . '" />';
```

### ⚫ RCE — `includes/class-mla-image-processor.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -110 +110 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $ghostscript_path ) + allowlist
 					$ghostscript_path = exec( 'dir /o:n/s/b ' . escapeshellarg( $explicit_path ) );
```

### ⚫ RCE — `includes/class-mla-image-processor.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -143 +143 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $explicit_path ) + allowlist
 				exec( 'test -e ' . escapeshellarg( $explicit_path ), $dummy, $ghostscript_path );
```

### ⚫ RCE — `includes/class-mla-image-processor.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-image-processor.php
+++ b/includes/class-mla-image-processor.php
@@ -157 +157 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $test_path ) + allowlist
 			exec('test -e ' . escapeshellarg( $test_path ), $dummy, $ghostscript_path);
```

### ⚫ XSS — `includes/class-mla-list-table.php:2152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-list-table.php
+++ b/includes/class-mla-list-table.php
@@ -2152 +2152 @@
+					// FIX: esc_html( $_REQUEST['mla_filter_term'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_taxonomy_filter_dropdown( isset( $_REQUEST['mla_filter_term'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_filter_term'] ) ) : 0 ); // phpcs:ignore
```

### ⚫ XSS — `includes/class-mla-main.php:1855` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -1855 +1855 @@
+				// FIX: esc_html( $_REQUEST['heading_suffix'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo ' - ' . esc_html( urldecode( wp_kses( wp_unslash( $_REQUEST['heading_suffix'] ), 'post' ) ) ) . wp_kses( $heading_tail, 'post' );
```

### ⚫ XSS — `includes/class-mla-main.php:1891` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -1891 +1891 @@
+					// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' - ' . esc_html__( 'post/parent results for', 'media-library-assistant' ) . ' "' . esc_html( trim( wp_kses( wp_unslash( $_REQUEST['s'] ) , 'post' ) ) ) . "\"" . wp_kses( $heading_tail, 'post' );
```

### ⚫ XSS — `includes/class-mla-main.php:1893` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -1893 +1893 @@
+					// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo ' - ' . esc_html__( 'search results for', 'media-library-assistant' ) . ' "' . esc_html( trim( wp_kses( wp_unslash( $_REQUEST['s'] ), 'post' ) ) ) . "\"" . wp_kses( $heading_tail, 'post' );
```

### ⚫ XSS — `includes/class-mla-main.php:1940` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-main.php
+++ b/includes/class-mla-main.php
@@ -1940 +1940 @@
+			// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 			echo sprintf( '<input type="hidden" name="page" value="%1$s" />', esc_html( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : MLACore::ADMIN_PAGE_SLUG ) ) . "\n";
```

### ⚫ XSS — `includes/class-mla-settings-custom-fields-tab.php:1886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-custom-fields-tab.php
+++ b/includes/class-mla-settings-custom-fields-tab.php
@@ -1886 +1886 @@
+					// FIX: esc_html( $_REQUEST['mla_custom_field_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_custom_field_status_dropdown( isset( $_REQUEST['mla_custom_field_status'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_custom_field_status'] ) ) : 'any' ); // phpcs:ignore
```

### ⚫ XSS — `includes/class-mla-settings-image-tab.php:1243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-image-tab.php
+++ b/includes/class-mla-settings-image-tab.php
@@ -1243 +1243 @@
+					// FIX: esc_html( $_REQUEST['mla_image_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_image_status_dropdown( isset( $_REQUEST['mla_image_status'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_image_status'] ) ) : 'any' ); // phpcs:ignore
```

### ⚫ XSS — `includes/class-mla-settings-iptc-exif-tab.php:2066` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-iptc-exif-tab.php
+++ b/includes/class-mla-settings-iptc-exif-tab.php
@@ -2066 +2066 @@
+					// FIX: esc_html( $_REQUEST['mla_iptc_exif_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_custom_field_status_dropdown( isset( $_REQUEST['mla_iptc_exif_status'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_iptc_exif_status'] ) ) : 'any' ); // phpcs:ignore
```

### ⚫ XSS — `includes/class-mla-settings-shortcodes-tab.php:1359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-shortcodes-tab.php
+++ b/includes/class-mla-settings-shortcodes-tab.php
@@ -1359 +1359 @@
+					// FIX: esc_html( $_REQUEST['mla_template_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_template_status_dropdown( isset( $_REQUEST['mla_template_status'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_template_status'] ) ) : 'any' ); // phpcs:ignore
```

### ⚫ XSS — `includes/class-mla-settings-upload-tab.php:1360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-settings-upload-tab.php
+++ b/includes/class-mla-settings-upload-tab.php
@@ -1360 +1360 @@
+					// FIX: esc_html( $_REQUEST['mla_upload_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo self::mla_get_upload_status_dropdown( isset( $_REQUEST['mla_upload_status'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['mla_upload_status'] ) ) : 'any' ); // phpcs:ignore
```

### ⚫ RCE — `includes/class-mla-shortcode-support.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -86 +86 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 				$return = exec( 'dir /o:n/s/b ' . escapeshellarg( $explicit_path ) );
```

### ⚫ RCE — `includes/class-mla-shortcode-support.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mla-shortcode-support.php
+++ b/includes/class-mla-shortcode-support.php
@@ -138 +138 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return ) + allowlist
 		$return = exec( 'test -e ' . escapeshellarg( $test_path ), $output, $return_arg );
```

---

```
======================================
Round Summary

Target:          media-library-assistant
Version:         3.39
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      83  FalsePositives(x-verified): 19
Root Cause:      echo MLAData::mla_parse_template( self::$page_template_array['page'], $page_valu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
