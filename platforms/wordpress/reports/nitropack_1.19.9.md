# Vulnerability Scan Report — `nitropack` v1.19.9

- Generated: 2026-07-29 04:56:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b1a55107caaa9e7685409c8f98284ac59e77723afb7fff0a99773a7b74a35361`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 16 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `classes/Integration/Plugin/CURCY_MultiCurrency.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/CURCY_MultiCurrency.php
+++ b/classes/Integration/Plugin/CURCY_MultiCurrency.php
@@ -84 +84 @@
+			// FIX: strip CR/LF and sanitize before header( $currency )
 			setcookie( 'np_wc_currency', $currency, $cookie_expiration, '/' ); // 1 week
```

### 🟠 DESERIALIZE — `classes/Integration/Plugin/GeoTargetingWP.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/GeoTargetingWP.php
+++ b/classes/Integration/Plugin/GeoTargetingWP.php
@@ -62 +62 @@
+                    // FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
                     return unserialize($this->getCache($key));
```

### 🟠 HEADER_INJECTION — `classes/Integration/Plugin/WCML.php:79` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/WCML.php
+++ b/classes/Integration/Plugin/WCML.php
@@ -79 +79 @@
+		// FIX: strip CR/LF and sanitize before header( $cookie_value )
 		setcookie( 'np_wc_currency', $cookie_value, $cookie_expiration, '/' ); // 1 week
```

### 🟠 HEADER_INJECTION — `classes/Integration/Plugin/WCML.php:105` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/WCML.php
+++ b/classes/Integration/Plugin/WCML.php
@@ -105 +105 @@
+		// FIX: strip CR/LF and sanitize before header( $cookie_value )
 		setcookie( 'np_wc_currency_language', $cookie_value, $cookie_expiration, '/' );
```

### 🟠 RCE — `classes/WordPress/Settings/PurgeCache.php:219` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/WordPress/Settings/PurgeCache.php
+++ b/classes/WordPress/Settings/PurgeCache.php
@@ -219 +219 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 			$result = call_user_func( array( ResidualCache::$modules[ $gde ], "clearCache" ) ); // This needs to be like this because of compatibility with PHP 5.6
```

### 🟠 HEADER_INJECTION — `nitropack-sdk/NitroPack/SDK/NitroPack.php:920` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/nitropack-sdk/NitroPack/SDK/NitroPack.php
+++ b/nitropack-sdk/NitroPack/SDK/NitroPack.php
@@ -920 +920 @@
+            // FIX: strip CR/LF and sanitize before header( $impactGroup )
             setcookie('nitroImpactGroup', $impactGroup, time() + 86400, '/', $_SERVER['HTTP_HOST']);
```

### 🟠 HEADER_INJECTION — `nitropack-sdk/NitroPack/SDK/Utils/CjHandler.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/nitropack-sdk/NitroPack/SDK/Utils/CjHandler.php
+++ b/nitropack-sdk/NitroPack/SDK/Utils/CjHandler.php
@@ -25 +25 @@
+        // FIX: strip CR/LF and sanitize before header( $cookie_name )
         setcookie($cookie_name, $cjevent, time() + (86400 * 395), "/", $domain, true, false);
```

### 🟢 XSS — `classes/Integration/Plugin/GravityForms.php:287` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/GravityForms.php
+++ b/classes/Integration/Plugin/GravityForms.php
@@ -287 +287 @@
+// FIX: esc_html( $block_shortcode )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode( $block_shortcode);
```

### 🟢 XSS — `classes/Integration/Plugin/GravityForms.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/GravityForms.php
+++ b/classes/Integration/Plugin/GravityForms.php
@@ -354 +354 @@
+// FIX: esc_html( $shortcode_attribute_string )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode( '[gravityform '.$shortcode_attribute_string.']');
```

### 🟢 XSS — `functions.php:453` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -453 +453 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 HEADER_INJECTION — `functions.php:2464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $header)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -2464 +2464 @@
+// FIX: strip CR/LF and sanitize before header( $header )
 header( $header, $replace, $response_code );
```

### ⚪ HEADER_INJECTION — `classes/Integration/Plugin/AeliaCurrencySwitcher.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/AeliaCurrencySwitcher.php
+++ b/classes/Integration/Plugin/AeliaCurrencySwitcher.php
@@ -113 +113 @@
+				// FIX: strip CR/LF and sanitize before header( $currency )
 				setcookie( 'np_wc_currency', $currency, $cookie_expiration, '/' );
```

### ⚪ LFI — `classes/Integration/Plugin/GeoTargetingWP.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Integration/Plugin/GeoTargetingWP.php
+++ b/classes/Integration/Plugin/GeoTargetingWP.php
@@ -208 +208 @@
+                // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
                 $this->cache[$key] = file_get_contents($cacheFile);
```

### ⚪ XSS — `classes/WordPress/Settings/Logger.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/WordPress/Settings/Logger.php
+++ b/classes/WordPress/Settings/Logger.php
@@ -52 +52 @@
+		// FIX: esc_html( $minimumLogLevel )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="logging<?php echo $minimumLogLevel ? '' : ' hidden'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Feature/AjaxShortcodes.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nitro_shortcode_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler shortcodeAjax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Integration/Plugin/GravityForms.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nitropack_gf_block_output_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler block_output_ajax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Integration/Plugin/GravityForms.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nitropack_gf_shortcode_output_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler shortcode_output_ajax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Integration/Plugin/TheEventsCalendar.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nitropack_widget_output_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler widget_output_ajax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Webhooks.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_reconfigure_webhooks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_reconfigure_webhooks() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/AutoPurge.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_auto_cache_purge_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_auto_cache_purge_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/BeaverBuilder.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_bb_cache_purge_sync_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_bb_cache_purge_sync_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/CacheWarmup.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_skip_cache_warmup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_skip_cache_warmup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/CacheWarmup.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_disable_warmup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_disable_warmup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/CPTOptimization.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_cacheable_post_types`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_cacheable_post_types() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/EditorClearCache.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_can_editor_clear_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_can_editor_clear_cache() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/GeneratePreview.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_passed_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_passed_onboarding() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/HTMLCompression.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_test_compression_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_test_compression_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/HTMLCompression.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_compression_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_compression_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/Logger.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_log_level_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_log_level_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WordPress/Settings/StockRefresh.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nitropack_set_stock_reduce_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nitropack_set_stock_reduce_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nitropack
Version:         1.19.9
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      30  FalsePositives(x-verified): 0
Root Cause:      setcookie( 'np_wc_currency', $currency, $cookie_expiration, '/' ); // 1 week
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
