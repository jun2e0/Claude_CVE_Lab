# Vulnerability Scan Report — `mailchimp-wp` v2.6.2

- Generated: 2026-08-04 05:55:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9965bbb2c508491e36a80d9218d8d146224c171b388bcf3971968aa29a2f075a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/eoi-post-types.php:1595` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -1595 +1595 @@
+// FIX: use an allowlist; validate_file($css_file) and restrict to a known base dir
 $css_file = file_get_contents( $css_path );
```

### 🟠 OPTIONS_WRITE — `includes/eoi-post-types.php:1736` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -1736 +1736 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'fca_eoi_last_provider', $meta[ 'provider' ] );
```

### 🟠 OPTIONS_WRITE — `includes/eoi-post-types.php:1737` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -1737 +1737 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'fca_eoi_last_form_meta', $meta );
```

### 🟠 SQLI — `includes/eoi-subscribers.php:348` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/eoi-subscribers.php
+++ b/includes/eoi-subscribers.php
@@ -348 +348 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb->get_results( "SELECT * FROM $table_name $where ORDER BY `time` DESC LIMIT $post_limit OFFSET $offset" );
```

### 🟢 LFI — `includes/eoi-functions.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $fca_eoi_meta); second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eoi-functions.php
+++ b/includes/eoi-functions.php
@@ -103 +103 @@
+// FIX: use an allowlist; validate_file($layout_html) and restrict to a known base dir
 $layout_html = str_replace('{{{layout}}}', file_get_contents( $html_path ), file_get_contents( $html_wrap_path ));
```

### 🟢 LFI — `includes/eoi-functions.php:372` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eoi-functions.php
+++ b/includes/eoi-functions.php
@@ -372 +372 @@
+// FIX: use an allowlist; validate_file($css_file) and restrict to a known base dir
 $css_file = file_get_contents( $css_path );
```

### 🔵 RCE — `includes/eoi-post-types.php:2084` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -2084 +2084 @@
-				$status = call_user_func( $provider . '_add_user', $this->settings, $_POST, $list_id );				
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $status ) + allowlist
+				$status = call_user_func( $provider . '_add_user', $this->settings, $_POST, $list_id );
```

### ⚪ XSS — `includes/eoi-post-types.php:2455` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -2455 +2455 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( "[easy-opt-in id=$id]" );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/eoi-post-types.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fca_eoi_subscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_subscribe() reads/renders post content or meta, dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fca_eoi_submit_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `providers/mailchimp/functions.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -158 +158 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `includes/eoi-uninstall.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-uninstall.php
+++ b/includes/eoi-uninstall.php
@@ -66 +66 @@
+// FIX: wp_http_validate_url( $return ) + host allowlist before the request
 $return = wp_remote_post( $url, $args );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -106 +106 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -117 +117 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ XSS — `providers/mailchimp/functions.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -171 +171 @@
+// FIX: esc_html( $lists_formatted )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $lists_formatted );
```

### ⚫ RCE — `includes/eoi-post-types.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -540 +540 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $provider ) + allowlist
 call_user_func( $provider . '_integration', $this->settings );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -21 +21 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key/$list_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -58 +58 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key/$list_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -68 +68 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `providers/mailchimp/functions.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -223 +223 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args);
```

### ⚫ SSRF — `providers/mailchimp/functions.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/providers/mailchimp/functions.php
+++ b/providers/mailchimp/functions.php
@@ -256 +256 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args);
```

### ⚫ XSS — `includes/eoi-post-types.php:2095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -2095 +2095 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses( "✗ Failed to add user - $status", K::allowed_html() );
```

### ⚫ XSS — `includes/eoi-post-types.php:2454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -2454 +2454 @@
+			// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div id='fca_eoi_banner_".esc_attr($id)."' style='display:none;'>";
```

### ⚫ XSS — `includes/eoi-post-types.php:2501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eoi-post-types.php
+++ b/includes/eoi-post-types.php
@@ -2501 +2501 @@
+			// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="fca_eoi_lightbox_<?php echo esc_attr( $id ) ?>"><?php echo wp_kses( $content, K::allowed_html() ) ?></div>
```

---

```
======================================
Round Summary

Target:          mailchimp-wp
Version:         2.6.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 14
Root Cause:      $css_file = file_get_contents( $css_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
