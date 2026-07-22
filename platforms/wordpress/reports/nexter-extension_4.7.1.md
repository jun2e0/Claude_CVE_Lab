# Vulnerability Scan Report — `nexter-extension` v4.7.1

- Generated: 2026-07-22 09:01:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73b3c025067fa7161d15ce3cf5b4b1ae9249d163d7b58502f478c4d3e7beafb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 LFI — `include/panel-settings/extensions/content-seo/class-content-seo.php:1200` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/content-seo/class-content-seo.php
+++ b/include/panel-settings/extensions/content-seo/class-content-seo.php
@@ -1200 +1200 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = ( is_array( $params ) && isset( $params['include'] ) && is_array( $params['include'] ) )
```

### 🟠 LFI — `include/panel-settings/extensions/content-seo/class-content-seo.php:1201` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/content-seo/class-content-seo.php
+++ b/include/panel-settings/extensions/content-seo/class-content-seo.php
@@ -1201 +1201 @@
+			// FIX: use an allowlist; validate_file($params['include']) and restrict to a known base dir
 			? $params['include']
```

### 🟡 LFI — `include/classes/load-code-snippet/nexter-code-snippet-render.php:2459` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/classes/load-code-snippet/nexter-code-snippet-render.php
+++ b/include/classes/load-code-snippet/nexter-code-snippet-render.php
@@ -2459 +2459 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents($existingFile);
```

### 🟡 SSRF — `include/panel-settings/class-nxt-panel-ajax-router.php:879` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/class-nxt-panel-ajax-router.php
+++ b/include/panel-settings/class-nxt-panel-ajax-router.php
@@ -879 +879 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `include/panel-settings/class-nxt-panel-ajax-router.php:1187` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/class-nxt-panel-ajax-router.php
+++ b/include/panel-settings/class-nxt-panel-ajax-router.php
@@ -1187 +1187 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, $args );
```

### 🟡 SSRF — `include/panel-settings/extensions/nexter-ext-cloudflare-captcha.php:755` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-cloudflare-captcha.php
+++ b/include/panel-settings/extensions/nexter-ext-cloudflare-captcha.php
@@ -755 +755 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `include/panel-settings/extensions/nexter-ext-google-captcha.php:452` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-google-captcha.php
+++ b/include/panel-settings/extensions/nexter-ext-google-captcha.php
@@ -452 +452 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `include/panel-settings/nexter-ext-library.php:81` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/nexter-ext-library.php
+++ b/include/panel-settings/nexter-ext-library.php
@@ -81 +81 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( self::$valid_url, array(
```

### 🟡 SSRF — `include/panel-settings/nxt-deactivate.php:615` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/nxt-deactivate.php
+++ b/include/panel-settings/nxt-deactivate.php
@@ -615 +615 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 LFI — `include/classes/load-code-snippet/nexter-code-snippet-render.php:1464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/include/classes/load-code-snippet/nexter-code-snippet-render.php
+++ b/include/classes/load-code-snippet/nexter-code-snippet-render.php
@@ -1464 +1464 @@
+// FIX: use an allowlist; validate_file($metaData['condition']) and restrict to a known base dir
 $metaData['condition']['add-display-rule'] = $include_exclude['include'];
```

### 🟢 LFI — `include/panel-settings/extensions/content-seo/class-content-seo.php:1205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/content-seo/class-content-seo.php
+++ b/include/panel-settings/extensions/content-seo/class-content-seo.php
@@ -1205 +1205 @@
+// FIX: use an allowlist; validate_file($schema_on) and restrict to a known base dir
 $schema_on    = ! empty( $include['schema'] );
```

### 🟢 LFI — `include/panel-settings/extensions/content-seo/class-content-seo.php:1210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/content-seo/class-content-seo.php
+++ b/include/panel-settings/extensions/content-seo/class-content-seo.php
@@ -1210 +1210 @@
+// FIX: use an allowlist; validate_file($include_secrets) and restrict to a known base dir
 $include_secrets = (bool) apply_filters( 'nexter_content_seo_export_include_secrets', ! empty( $include['credentials'] ) );
```

### 🟢 DESERIALIZE — `include/panel-settings/extensions/nexter-ext-replace-url.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data/$from/$to)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-replace-url.php
+++ b/include/panel-settings/extensions/nexter-ext-replace-url.php
@@ -280 +280 @@
+// FIX: json_decode($unserialized) OR unserialize($unserialized, ['allowed_classes' => false])
 $unserialized = @unserialize( $serialized_string );
```

### 🟢 DESERIALIZE — `include/panel-settings/extensions/nexter-ext-replace-url.php:339` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data/$from/$to)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-replace-url.php
+++ b/include/panel-settings/extensions/nexter-ext-replace-url.php
@@ -339 +339 @@
+// FIX: json_decode($unserialized) OR unserialize($unserialized, ['allowed_classes' => false])
 $unserialized = @unserialize( $serialized_string );
```

### 🔵 LFI — `include/classes/load-code-snippet/nexter-code-snippet-render.php:2236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/classes/load-code-snippet/nexter-code-snippet-render.php
+++ b/include/classes/load-code-snippet/nexter-code-snippet-render.php
@@ -2236 +2236 @@
+		// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 		$content = file_get_contents( $uploaded_file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/panel-settings/nexter-ext-library.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nexter_license_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax nexter_licence_deactivate_license() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/panel-settings/nexter-ext-library.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nexter_license_activate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax nexter_licence_activate_license() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/classes/load-code-snippet/nexter-code-snippet-render.php:530` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:create_code_snippets`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax create_new_snippet() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/classes/load-code-snippet/nexter-code-snippet-render.php:531` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_edit_code_snippets`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax update_edit_snippet() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/classes/load-code-snippet/nexter-code-snippet-render.php:536` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fetch_code_snippet_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax fetch_code_snippet_status() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `include/panel-settings/class-nxt-panel-ajax-router.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/class-nxt-panel-ajax-router.php
+++ b/include/panel-settings/class-nxt-panel-ajax-router.php
@@ -898 +898 @@
+// FIX: json_decode($plugin_info) OR unserialize($plugin_info, ['allowed_classes' => false])
 $plugin_info = @unserialize( $body );
```

### ⚫ SSRF — `include/panel-settings/extensions/nexter-ext-rollback-manager.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-rollback-manager.php
+++ b/include/panel-settings/extensions/nexter-ext-rollback-manager.php
@@ -215 +215 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $request, array( 'timeout' => 15 ) );
```

### ⚫ SSRF — `include/panel-settings/extensions/nexter-ext-smtp-email.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-smtp-email.php
+++ b/include/panel-settings/extensions/nexter-ext-smtp-email.php
@@ -195 +195 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://oauth2.googleapis.com/token', [
```

### ⚫ SSRF — `include/panel-settings/extensions/nexter-ext-smtp-email.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/panel-settings/extensions/nexter-ext-smtp-email.php
+++ b/include/panel-settings/extensions/nexter-ext-smtp-email.php
@@ -220 +220 @@
+// FIX: wp_http_validate_url( $userinfo ) + host allowlist before the request
 $userinfo = wp_remote_get('https://www.googleapis.com/oauth2/v2/userinfo', [
```

### ⚫ XSS — `include/nexter-template/importer/class.wordpress-importer.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/nexter-template/importer/class.wordpress-importer.php
+++ b/include/nexter-template/importer/class.wordpress-importer.php
@@ -384 +384 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . wp_kses_post($user_id->get_error_message());
```

---

```
======================================
Round Summary

Target:          nexter-extension
Version:         4.7.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 5
Root Cause:      $include = ( is_array( $params ) && isset( $params['include'] ) && is_array( $pa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
