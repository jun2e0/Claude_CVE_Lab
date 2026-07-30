# Vulnerability Scan Report — `embedpress` v4.6.2

- Generated: 2026-07-30 08:33:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `934e270af6c804ae556d51b7a76e080654fbfa852b77f0f8b8ba6dd2bc7f8b0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 14 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 18 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `Core/LocalizationManager.php:593` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/Core/LocalizationManager.php
+++ b/Core/LocalizationManager.php
@@ -593 +593 @@
+            // FIX: strip CR/LF and sanitize before header( $cookie )
             header('Set-Cookie: ' . $cookie, false);
```

### 🟠 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:449` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -449 +449 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( EMBEDPRESS_PLG_NAME, $settings);
```

### 🟠 OPTIONS_WRITE — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:463` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -463 +463 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option(GoogleReviewsRenderer::OPT_API_KEY, sanitize_text_field($api_key));
```

### 🟠 OPTIONS_WRITE — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:487` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -487 +487 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option(GoogleReviewsRenderer::OPT_APIFY_TOKEN, sanitize_text_field($apify));
```

### 🟢 OPTIONS_WRITE — `EmbedPress/Ends/Back/Handler.php:318` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -318 +318 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ep_instagram_account_data', $get_instagram_data);
```

### 🟢 SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRenderer.php:1934` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $q/$session_token)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
@@ -1934 +1934 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### 🟢 OPTIONS_WRITE — `EmbedPress/Includes/Classes/Helper.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $blockid/$source_url)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Helper.php
+++ b/EmbedPress/Includes/Classes/Helper.php
@@ -294 +294 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($source_temp_option_name, json_encode($sources));
```

### 🟢 XSS — `EmbedPress/Shortcode.php:1216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $html)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Shortcode.php
+++ b/EmbedPress/Shortcode.php
@@ -1216 +1216 @@
+// FIX: esc_html( $dom )   /* or esc_attr / wp_kses_post depending on context */
 echo $dom;
```

### 🟢 XXE — `EmbedPress/simple_html_dom.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $str)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/EmbedPress/simple_html_dom.php
+++ b/EmbedPress/simple_html_dom.php
@@ -164 +164 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 return $dom->load($str, $lowercase, $stripRN);
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -173 +173 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( EMBEDPRESS_PLG_NAME, $settings );
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -182 +182 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( EMBEDPRESS_PLG_NAME, $settings);
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -217 +217 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( EMBEDPRESS_PLG_NAME, $settings);
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:888` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -888 +888 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'embedpress_analytics_tracking_enabled', intval( $_POST['analytics_tracking'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:944` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -944 +944 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( EMBEDPRESS_PLG_NAME, $settings );
```

### 🔵 OPTIONS_WRITE — `EmbedPress/Includes/Classes/EmbedPress_Plugin_Usage_Tracker.php:782` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/EmbedPress_Plugin_Usage_Tracker.php
+++ b/EmbedPress/Includes/Classes/EmbedPress_Plugin_Usage_Tracker.php
@@ -782 +782 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'wpins_deactivation_reason_' . $this->plugin_name, $values );
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -123 +123 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( EMBEDPRESS_PLG_NAME, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:478` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -478 +478 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:500` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -500 +500 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -516 +516 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:531` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -531 +531 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:542` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -542 +542 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:555` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -555 +555 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( EMBEDPRESS_PLG_NAME, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:573` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -573 +573 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:593` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -593 +593 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -651 +651 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Ends/Back/Settings/EmbedpressSettings.php:805` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
+++ b/EmbedPress/Ends/Back/Settings/EmbedpressSettings.php
@@ -805 +805 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($option_name, $settings);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Includes/Classes/Analytics/REST_API.php:1452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Analytics/REST_API.php
+++ b/EmbedPress/Includes/Classes/Analytics/REST_API.php
@@ -1452 +1452 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('embedpress_analytics_tracking_enabled', $enabled);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -479 +479 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option(GoogleReviewsRenderer::OPT_CACHE_TTL, $ttl);
```

### ⚪ OPTIONS_WRITE — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:497` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -497 +497 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option(GoogleReviewsRenderer::OPT_SEARCH_PROVIDER, $sp);
```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_dismiss_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_skip_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_skip_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/FeatureNoticeManager.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:embedpress_view_feature_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_view_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:lock_content_form_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'lock_content_form_handler' -> lock_content_form_handler() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:embedpress_gutenberg_password_check`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'embedpress_gutenberg_password_check' -> gutenberg_password_check() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `EmbedPress/Includes/Classes/Helper.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:loadmore_data_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'loadmore_data_handler' -> loadmore_data_handler() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRestController.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRestController.php
@@ -517 +517 @@
+            // FIX: wp_http_validate_url( $res ) + host allowlist before the request
             $res = wp_remote_get('https://api.apify.com/v2/users/me?token=' . rawurlencode($key), ['timeout' => 12]);
```

### ⚫ OPTIONS_WRITE — `EmbedPress/Ends/Back/Handler.php:833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -833 +833 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('ep_instagram_account_data', $data);
```

### ⚫ SSRF — `EmbedPress/Includes/Classes/GoogleReviewsRenderer.php:1770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $place_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
+++ b/EmbedPress/Includes/Classes/GoogleReviewsRenderer.php
@@ -1770 +1770 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(self::ENDPOINT_NEW_DETAILS . rawurlencode($place_id), [
```

### ⚫ PATH_TRAVERSAL — `EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php
+++ b/EmbedPress/Includes/Classes/Pdf_Thumbnail_Handler.php
@@ -192 +192 @@
+// FIX: sanitize_file_name( basename( $thumb_path ) ) + base-dir containment check
 file_put_contents($thumb_path, $decoded);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -184 +184 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.instagram.com/v24.0/me?fields=id,username&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -186 +186 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.facebook.com/v19.0/me/accounts?fields=connected_instagram_account{id,name,username,followers_count}&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -227 +227 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.instagram.com/v24.0/me?fields=biography,id,username,website,followers_count,media_count,profile_picture_url,name&access_token=' . $access_token);
```

### ⚫ SSRF — `EmbedPress/Ends/Back/Handler.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/EmbedPress/Ends/Back/Handler.php
+++ b/EmbedPress/Ends/Back/Handler.php
@@ -229 +229 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.facebook.com/v19.0/me/accounts?fields=connected_instagram_account{id,name,username,followers_count}&access_token=' . $access_token);
```

---

```
======================================
Round Summary

Target:          embedpress
Version:         4.6.2
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      35  FalsePositives(x-verified): 8
Root Cause:      header('Set-Cookie: ' . $cookie, false);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
