# Vulnerability Scan Report — `accelerated-mobile-pages` v1.1.15

- Generated: 2026-07-28 01:55:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `179e22cdd9dc87d6e30f55e925c51731fd830bce8ec030bfa9e380c2b657a387`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `templates/template-mode/template-mode.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/templates/template-mode/template-mode.php
+++ b/templates/template-mode/template-mode.php
@@ -113 +113 @@
+		  // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
 		  header("Access-Control-Allow-Origin:".esc_attr($_SERVER['HTTP_ORIGIN']) );
```

### 🟡 XSS — `includes/features/functions.php:1517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/features/functions.php
+++ b/includes/features/functions.php
@@ -1517 +1517 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 SSRF — `includes/updater/update.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -64 +64 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $store_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 SSRF — `includes/updater/update.php:228` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -228 +228 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $pluginItemStoreUrl, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 XSS — `pagebuilder/inc/adminAjaxContents.php:99` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pagebuilder/inc/adminAjaxContents.php
+++ b/pagebuilder/inc/adminAjaxContents.php
@@ -99 +99 @@
+// FIX: esc_html( $export_data )   /* or esc_attr / wp_kses_post depending on context */
 echo $export_data; // escaped above
```

### 🔵 LFI — `templates/features.php:8133` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/templates/features.php
+++ b/templates/features.php
@@ -8133 +8133 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content = file_get_contents($_FILES["file"]["tmp_name"]);
```

### 🔵 XSS — `templates/features.php:8140` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/templates/features.php
+++ b/templates/features.php
@@ -8140 +8140 @@
+				// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 				echo $content;
```

### ⚪ XSS — `templates/features.php:8798` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/features.php
+++ b/templates/features.php
@@ -8798 +8798 @@
+	// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 	if(preg_match('/<form class="mv-create-print-form">(.*?)<\/form>/s', $content)){
```

### ⚪ XSS — `templates/features.php:8799` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/features.php
+++ b/templates/features.php
@@ -8799 +8799 @@
+		// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 		$content = preg_replace('/<form class="mv-create-print-form">(.*?)<\/form>/s', '', $content);
```

### 🟣 BROKEN_ACCESS_CONTROL — `templates/features.php:10600` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ampforwp_search_infinite_scroll_post`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ampforwp_search_infinite_scroll_post() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ampforwp_filtered_post_nounce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `templates/features.php:10624` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ampforwp_infinite_scroll_post_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ampforwp_infinite_scroll_post_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ampforwp-verify-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `templates/features.php:9454` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ampforwp_referesh_related_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ampforwp_referesh_related_post() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `includes/options/redux-core/inc/class.redux_functions.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.redux_functions.php
+++ b/includes/options/redux-core/inc/class.redux_functions.php
@@ -192 +192 @@
+                    // FIX: strip CR/LF and sanitize before header( $ver )
                     setcookie( "redux_update_check", $ver, time() + 3600, '/' );
```

### ⚫ SSRF — `includes/features/functions.php:1514` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/features/functions.php
+++ b/includes/features/functions.php
@@ -1514 +1514 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ SSRF — `includes/options/redux-core/inc/class.p.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.p.php
+++ b/includes/options/redux-core/inc/class.p.php
@@ -233 +233 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request(
```

### ⚫ SSRF — `includes/options/redux-core/inc/class.redux_helpers.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.redux_helpers.php
+++ b/includes/options/redux-core/inc/class.redux_helpers.php
@@ -218 +218 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_post(
```

### ⚫ XSS — `templates/template-mode/template-mode.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/template-mode/template-mode.php
+++ b/templates/template-mode/template-mode.php
@@ -136 +136 @@
+// FIX: esc_html( $comment_status )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($comment_status);
```

### ⚫ PATH_TRAVERSAL — `includes/options/redux-core/inc/class.redux_filesystem.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.redux_filesystem.php
+++ b/includes/options/redux-core/inc/class.redux_filesystem.php
@@ -195 +195 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = copy( $file, $destination );
```

### ⚫ PATH_TRAVERSAL — `includes/options/redux-core/inc/class.redux_filesystem.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.redux_filesystem.php
+++ b/includes/options/redux-core/inc/class.redux_filesystem.php
@@ -201 +201 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = $wp_filesystem->copy( $file, $destination, $overwrite, $chmod );
```

### ⚫ HEADER_INJECTION — `includes/options/redux-core/inc/class.p.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.p.php
+++ b/includes/options/redux-core/inc/class.p.php
@@ -294 +294 @@
+                // FIX: strip CR/LF and sanitize before header( $is_xhr )
                 header( 'Content-type: application/' . ( $is_xhr ? 'json' : 'x-javascript' ) );
```

### ⚫ XSS — `includes/options/redux-core/inc/class.p.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. 3 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.p.php
+++ b/includes/options/redux-core/inc/class.p.php
@@ -303 +303 @@
+                // FIX: esc_html( $jsonp_callback )   /* or esc_attr / wp_kses_post depending on context */
                 print $jsonp_callback ? "$jsonp_callback($json)" : $json;
```

### ⚫ XSS — `includes/options/redux-core/inc/class.redux_admin_notices.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/options/redux-core/inc/class.redux_admin_notices.php
+++ b/includes/options/redux-core/inc/class.redux_admin_notices.php
@@ -101 +101 @@
+                                    // FIX: esc_html( $add_style )   /* or esc_attr / wp_kses_post depending on context */
                                     echo '<div ' . $add_style . ' class="' . esc_attr( $notice['type'] ) . ' notice is-dismissable"><p>' . wp_kses_post( $notice['msg'] ) . '&nbsp;&nbsp;<a href="?dismiss=true&amp;id=' . esc_attr( $notice['id'] ) . $pageName . $curTab . '">' . esc_html__( 'Dismiss', 'accelerated-mobile-pages' ) . '</a>.</p></div>';
```

### ⚫ XSS — `includes/updater/update.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -163 +163 @@
+        // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode(array("status"=>$status,"message"=>$message,"other"=> $selectedOption['amp-license'][$ampforwp_license_activate]));
```

### ⚫ XSS — `includes/updater/update.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -239 +239 @@
+            // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_json_encode(array('status'=>500,"message"=>$message,"test"=>$selectedOption['amp-license'][$ampforwp_license_deactivate], "dsc"=>$pluginItemStoreUrl));
```

### ⚫ XSS — `includes/updater/update.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -257 +257 @@
+        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode(array('status'=>200,"message"=>$message));
```

### ⚫ XSS — `includes/updater/update.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updater/update.php
+++ b/includes/updater/update.php
@@ -278 +278 @@
+                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                     <p><?php echo esc_html($message); ?></p>
```

---

```
======================================
Round Summary

Target:          accelerated-mobile-pages
Version:         1.1.15
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 14
Root Cause:      header("Access-Control-Allow-Origin:".esc_attr($_SERVER['HTTP_ORIGIN']) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
