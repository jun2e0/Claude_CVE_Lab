# Vulnerability Scan Report — `wp-fastest-cache` v1.4.9

- Generated: 2026-07-17 02:48:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c55305f1525409184bbc5f467db1a1a85f6aa94e1f4d11b8f2aef4cb93b50220`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 25 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `inc/cdn.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cdn.php
+++ b/inc/cdn.php
@@ -53 +53 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/purge_cache', $header);
```

### ⚪ SSRF — `inc/cdn.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cdn.php
+++ b/inc/cdn.php
@@ -77 +77 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/rocket_loader', $header);
```

### ⚪ SSRF — `inc/cdn.php:106` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cdn.php
+++ b/inc/cdn.php
@@ -106 +106 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/browser_cache_ttl', $header);
```

### ⚪ SSRF — `inc/cdn.php:139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cdn.php
+++ b/inc/cdn.php
@@ -139 +139 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zoneid.'/settings/minify', $header);
```

### ⚪ SSRF — `inc/cdn.php:187` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cdn.php
+++ b/inc/cdn.php
@@ -187 +187 @@
+		        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		        $response = wp_remote_request("https://api.cloudflare.com/client/v4/zones/?page=$page&per_page=1000", $header);
```

### ⚪ LFI — `wpFastestCache.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -70 +70 @@
+			// FIX: use an allowlist; validate_file($htaccess) and restrict to a known base dir
 			$htaccess = file_get_contents($path.".htaccess");
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:75` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -75 +75 @@
+			// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 			@file_put_contents($path.".htaccess", $htaccess);
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:290` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -290 +290 @@
+							// FIX: sanitize_file_name( basename( $sources ) ) + base-dir containment check
 							if($sources = @scandir($this->getWpContentDir("/cache/wpfc-minified/").$path[1], 1)){
```

### ⚪ XSS — `wpFastestCache.php:302` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -302 +302 @@
+									// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 									echo file_get_contents($this->getWpContentDir("/cache/wpfc-minified/").$path[1]."/".$sources[0]);
```

### ⚪ LFI — `wpFastestCache.php:302` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -302 +302 @@
+									// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 									echo file_get_contents($this->getWpContentDir("/cache/wpfc-minified/").$path[1]."/".$sources[0]);
```

### ⚪ LFI — `wpFastestCache.php:768` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -768 +768 @@
+			// FIX: use an allowlist; validate_file($htaccess) and restrict to a known base dir
 			$htaccess = @file_get_contents($path.".htaccess");
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:776` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -776 +776 @@
+			// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 			@file_put_contents($path.".htaccess", $htaccess);
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1464` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1464 +1464 @@
+							// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 							rename($path, $this->getWpContentDir("/cache/tmpWpfc/").time());
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1466` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1466 +1466 @@
+							// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 							@unlink($path);
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1732` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1732 +1732 @@
+					// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 					rename($path, $move_to);
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1755` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1755 +1755 @@
+					// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 					@unlink($this->getWpContentDir("/cache/all/").$path."/index.html");
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1759` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1759 +1759 @@
+					// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 					@unlink($this->getWpContentDir("/cache/wpfc-mobile-cache/").$path."/index.html");
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1781` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1781 +1781 @@
+		// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 		public function unlink($path){
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:1783` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -1783 +1783 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				unlink($path);
```

### ⚪ SSRF — `wpFastestCache.php:2018` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2018 +2018 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get($url, array('user-agent' => $user_agent, 'timeout' => 10, 'sslverify' => false, 'headers' => array("cache-control" => "no-store, no-cache, must-revalidate, post-check=0, pre-check=0")));
```

### ⚪ LFI — `wpFastestCache.php:2096` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2096 +2096 @@
+			// FIX: use an allowlist; validate_file($htaccess) and restrict to a known base dir
 			$htaccess = @file_get_contents($path.".htaccess");
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:2104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2104 +2104 @@
+			// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 			@file_put_contents($path.".htaccess", $htaccess);
```

### ⚪ PATH_TRAVERSAL — `wpFastestCache.php:2302` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2302 +2302 @@
+		                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 		                @unlink($path);
```

### ⚪ XSS — `wpFastestCache.php:2636` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2636 +2636 @@
+							// FIX: esc_html( $myfile )   /* or esc_attr / wp_kses_post depending on context */
 							$myfile = fopen($path, "r") or die("Unable to open file!");
```

### ⚪ LFI — `wpFastestCache.php:2636` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpFastestCache.php
+++ b/wpFastestCache.php
@@ -2636 +2636 @@
+							// FIX: use an allowlist; validate_file($myfile) and restrict to a known base dir
 							$myfile = fopen($path, "r") or die("Unable to open file!");
```

---

```
======================================
Round Summary

Target:          wp-fastest-cache
Version:         1.4.9
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      25  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_request('https://api.cloudflare.com/client/v4/zones/'.$zon
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
