# Vulnerability Scan Report — `clearfy` v2.4.3

- Generated: 2026-07-25 12:22:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99537deffca810821f5fbb0c47e85b3515860ed525e3ae11f3a11fb0fef5db95`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `includes/classes/class.configurate-performance.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.configurate-performance.php
+++ b/includes/classes/class.configurate-performance.php
@@ -366 +366 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_url, home_url() ) )
 wp_redirect($new_url, 301);
```

### ⚪ PATH_TRAVERSAL — `components/cache/includes/helpers.php:405` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -405 +405 @@
+			// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 			@unlink($path . "wp-content/wp-cache-config.php");
```

### ⚪ SQLI — `components/cache/includes/helpers.php:717` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -717 +717 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $terms )   /* never interpolate raw */
 				$terms = $wpdb->get_results("SELECT * FROM `" . $wpdb->prefix . "term_relationships` WHERE `object_id`=" . $post_id, ARRAY_A);
```

### ⚪ PATH_TRAVERSAL — `components/cache/includes/helpers.php:747` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -747 +747 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				@unlink(self::getWpContentDir("/cache/all/") . $path . "/index.html");
```

### ⚪ PATH_TRAVERSAL — `components/cache/includes/helpers.php:751` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -751 +751 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				@unlink(self::getWpContentDir("/cache/wclearfy-mobile-cache/") . $path . "/index.html");
```

### ⚪ LFI — `components/cache/includes/helpers.php:1121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -1121 +1121 @@
+		// FIX: use an allowlist; validate_file($htaccess) and restrict to a known base dir
 		$htaccess = @file_get_contents($path . ".htaccess");
```

### ⚪ PATH_TRAVERSAL — `components/cache/includes/helpers.php:1172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/helpers.php
+++ b/components/cache/includes/helpers.php
@@ -1172 +1172 @@
+			// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 			file_put_contents($path . ".htaccess", $htaccess);
```

## Cross-verified false positives

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $email/$key/$zoneid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -36 +36 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/purge_cache', $header);
```

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $email/$key/$zoneid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -52 +52 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/rocket_loader', $header);
```

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $email/$key/$zoneid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -85 +85 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/browser_cache_ttl', $header);
```

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $email/$key/$zoneid)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -117 +117 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/minify', $header);
```

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -268 +268 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get($_GET["url"], array('timeout' => 20, 'user-agent' => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.11; rv:64.0) Gecko/20100101 Firefox/64.0"));
```

### ⚫ SSRF — `components/cache/includes/todo_cdn.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/components/cache/includes/todo_cdn.php
+++ b/components/cache/includes/todo_cdn.php
@@ -157 +157 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/?page=1&per_page=1000', $header);
```

---

```
======================================
Round Summary

Target:          clearfy
Version:         2.4.3
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      wp_redirect($new_url, 301);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
