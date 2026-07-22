# Vulnerability Scan Report — `wp-compress-image-optimizer` v7.10.09

- Generated: 2026-07-22 09:51:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ebb5df19699272cc4a0d1a688ee6668c17fa3a8469e1aade3280e6de77af236`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 21 |
| ⚪ needs_review | 24 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟠 XSS — `api/v2/health.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/api/v2/health.php
+++ b/api/v2/health.php
@@ -88 +88 @@
+// FIX: esc_html( $submitted )   /* or esc_attr / wp_kses_post depending on context */
 echo $submitted;
```

### 🟠 XSS — `classes/ajax.class.php:5327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/ajax.class.php
+++ b/classes/ajax.class.php
@@ -5327 +5327 @@
+        // FIX: esc_html( $apikey )   /* or esc_attr / wp_kses_post depending on context */
         if ($apikey === '' || $ts <= 0 || $sig === '' || abs(time() - $ts) > 60) { http_response_code(401); exit('auth'); }
```

### 🟠 XSS — `classes/ajax.class.php:5329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/ajax.class.php
+++ b/classes/ajax.class.php
@@ -5329 +5329 @@
+        // FIX: esc_html( $expected )   /* or esc_attr / wp_kses_post depending on context */
         if (!hash_equals($expected, $sig)) { http_response_code(401); exit('sig'); }
```

### 🟠 XSS — `classes/ajax.class.php:5717` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/ajax.class.php
+++ b/classes/ajax.class.php
@@ -5717 +5717 @@
+        // FIX: esc_html( $apikey )   /* or esc_attr / wp_kses_post depending on context */
         if ($apikey === '' || $ts <= 0 || $sig === '' || abs(time() - $ts) > 60) { http_response_code(401); exit('auth'); }
```

### 🟠 XSS — `classes/ajax.class.php:5719` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/ajax.class.php
+++ b/classes/ajax.class.php
@@ -5719 +5719 @@
+        // FIX: esc_html( $expected )   /* or esc_attr / wp_kses_post depending on context */
         if (!hash_equals($expected, $sig)) { http_response_code(401); exit('sig'); }
```

### 🟠 XSS — `classes/media_library_live.class.php:1327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/media_library_live.class.php
+++ b/classes/media_library_live.class.php
@@ -1327 +1327 @@
+            // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
             echo "<div class=\"updated\"><p>{$message}</p></div>";
```

### 🟠 XSS — `classes/media_library_live.class.php:1330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/media_library_live.class.php
+++ b/classes/media_library_live.class.php
@@ -1330 +1330 @@
+            // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
             echo "<div class=\"updated\"><p>{$message}</p></div>";
```

### 🟠 SSRF — `wp-compress-core.php:3036` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wp-compress-core.php
+++ b/wp-compress-core.php
@@ -3036 +3036 @@
+            // FIX: wp_http_validate_url( $download ) + host allowlist before the request
             $download = wp_remote_get($testUrl, ['timeout' => 10, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### 🟡 SSRF — `addons/legacy/compress.php:5206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/legacy/compress.php
+++ b/addons/legacy/compress.php
@@ -5206 +5206 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($optimizedUrl);
```

### 🟡 LFI — `addons/v2/v2-lcp-health.php:93` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-lcp-health.php
+++ b/addons/v2/v2-lcp-health.php
@@ -93 +93 @@
+// FIX: use an allowlist; validate_file($dir) and restrict to a known base dir
 ? json_decode((string) @file_get_contents($dir . 'lcp_heal.json'), true)
```

### 🟡 LFI — `addons/v2/v2-lcp-health.php:100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-lcp-health.php
+++ b/addons/v2/v2-lcp-health.php
@@ -100 +100 @@
+// FIX: use an allowlist; validate_file($j) and restrict to a known base dir
 $j = json_decode((string) @file_get_contents($lcp_file), true);
```

### 🟡 LFI — `fixCss.php:158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -158 +158 @@
+// FIX: use an allowlist; validate_file($fileContents) and restrict to a known base dir
 $fileContents = file_get_contents($filePath);
```

### 🟡 XSS — `fixCss.php:172` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -172 +172 @@
+// FIX: esc_html( $fileContents )   /* or esc_attr / wp_kses_post depending on context */
 echo $fileContents;
```

### 🟢 XSS — `addons/local/delivery.php:852` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/addons/local/delivery.php
+++ b/addons/local/delivery.php
@@ -852 +852 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 $this->writeLog(print_r($downloadImage, true));
```

### 🟢 PATH_TRAVERSAL — `addons/local/delivery.php:895` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/local/delivery.php
+++ b/addons/local/delivery.php
@@ -895 +895 @@
+// FIX: sanitize_file_name( basename( $imagePath ) ) + base-dir containment check
 unlink($imagePath);
```

### 🟢 PATH_TRAVERSAL — `addons/local/delivery.php:900` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/local/delivery.php
+++ b/addons/local/delivery.php
@@ -900 +900 @@
+// FIX: sanitize_file_name( basename( $imagePath ) ) + base-dir containment check
 unlink($imagePath);
```

### 🟢 PATH_TRAVERSAL — `addons/local/delivery.php:917` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/addons/local/delivery.php
+++ b/addons/local/delivery.php
@@ -917 +917 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 unlink($path . '/' . $fileinfo->getFilename());
```

### 🟢 SSRF — `addons/v2/v2-callback.php:2739` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-callback.php
+++ b/addons/v2/v2-callback.php
@@ -2739 +2739 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_get($bytes_url, [
```

### 🟢 PATH_TRAVERSAL — `addons/v2/v2-callback.php:2793` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-callback.php
+++ b/addons/v2/v2-callback.php
@@ -2793 +2793 @@
+// FIX: sanitize_file_name( basename( $written ) ) + base-dir containment check
 $written = @file_put_contents($tmp_path, $bytes);
```

### 🟢 PATH_TRAVERSAL — `addons/v2/v2-callback.php:2802` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-callback.php
+++ b/addons/v2/v2-callback.php
@@ -2802 +2802 @@
+// FIX: sanitize_file_name( basename( $tmp_path ) ) + base-dir containment check
 if (!@rename($tmp_path, $output_path)) {
```

### 🟢 HEADER_INJECTION — `addons/v2/v2-rung-intercept.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-rung-intercept.php
+++ b/addons/v2/v2-rung-intercept.php
@@ -77 +77 @@
+// FIX: strip CR/LF and sanitize before header( $exact_abs )
 header('Content-Length: ' . (string) filesize($exact_abs));
```

### 🟢 LFI — `addons/v2/v2-rung-intercept.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-rung-intercept.php
+++ b/addons/v2/v2-rung-intercept.php
@@ -80 +80 @@
+// FIX: use an allowlist; validate_file($exact_abs) and restrict to a known base dir
 readfile($exact_abs);
```

### 🔵 XSS — `addons/cdn/cdn-rewrite.php:4616` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -4616 +4616 @@
+            // FIX: esc_html( $url_key )   /* or esc_attr / wp_kses_post depending on context */
             return print_r(['key' => $url_key, 'url' => $url, 'call' => $call], true);
```

### 🔵 XSS — `templates/admin/debug_tool.php:1330` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin/debug_tool.php
+++ b/templates/admin/debug_tool.php
@@ -1330 +1330 @@
+                    // FIX: esc_html( $removeFonts )   /* or esc_attr / wp_kses_post depending on context */
                     echo implode("\n", $removeFonts);
```

### ⚪ XSS — `addons/cdn/cdn-rewrite.php:519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -519 +519 @@
+            // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
             return print_r([$url, $remove_site_url], true);
```

### ⚪ XSS — `addons/cdn/cdn-rewrite.php:579` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -579 +579 @@
+            // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
             return print_r([$url, $formatted_url], true);
```

### ⚪ XSS — `addons/cdn/cdn-rewrite.php:817` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -817 +817 @@
+                // FIX: esc_html( $zone_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<link rel="dns-prefetch" href="//' . self::$zone_name . '" />';
```

### ⚪ XSS — `addons/cdn/cdn-rewrite.php:818` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -818 +818 @@
+                // FIX: esc_html( $zone_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<link rel="preconnect" href="https://' . self::$zone_name . '">';
```

### ⚪ XSS — `addons/cdn/cdn-rewrite.php:823` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -823 +823 @@
+                // FIX: esc_html( $zone_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<link rel="preconnect" href="https://' . self::$zone_name . '" crossorigin>';
```

### ⚪ PATH_TRAVERSAL — `addons/cdn/cdn-rewrite.php:5871` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/cdn-rewrite.php
+++ b/addons/cdn/cdn-rewrite.php
@@ -5871 +5871 @@
+                    // FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
                     fwrite($fp, 'URL: ' . $url . "\r\n");
```

### ⚪ SSRF — `addons/criticalCss/criticalCss-v2.php:372` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/criticalCss/criticalCss-v2.php
+++ b/addons/criticalCss/criticalCss-v2.php
@@ -372 +372 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get($url . '?criticalCombine=true', [
```

### ⚪ XSS — `addons/local/delivery.php:491` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/local/delivery.php
+++ b/addons/local/delivery.php
@@ -491 +491 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             $this->writeLog('Updating Image Stats ' . $imageID . ' ' . print_r($stats, true));
```

### ⚪ LFI — `classes/media_library_live.class.php:801` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/media_library_live.class.php
+++ b/classes/media_library_live.class.php
@@ -801 +801 @@
+        // FIX: use an allowlist; validate_file($output) and restrict to a known base dir
         $output .= '<div class="wpc-ml-subtitle">' . $filesize . '<a class="wpc-ml-action wps-ic-exclude-live" data-action="include" data-attachment_id="' . $imageID . '">' . self::svg_plus() . ' ' . esc_html__('Include', 'wp-compress-image-optimizer') . '</a></div>';
```

### ⚪ LFI — `classes/media_library_live.class.php:931` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/media_library_live.class.php
+++ b/classes/media_library_live.class.php
@@ -931 +931 @@
+            // FIX: use an allowlist; validate_file($output) and restrict to a known base dir
             $output .= '<div class="wpc-ml-subtitle">' . $ex_filesize . '<a class="wpc-ml-action wps-ic-exclude-live" data-action="include" data-attachment_id="' . $imageID . '">' . self::svg_plus() . ' ' . esc_html__('Include', 'wp-compress-image-optimizer') . '</a></div>';
```

### ⚪ LFI — `classes/media_library_live.class.php:1059` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/media_library_live.class.php
+++ b/classes/media_library_live.class.php
@@ -1059 +1059 @@
+                // FIX: use an allowlist; validate_file($output) and restrict to a known base dir
                 $output .= '<div class="wpc-ml-subtitle">' . $filesize . '<a class="wpc-ml-action wps-ic-exclude-live" data-action="include" data-attachment_id="' . $imageID . '">' . self::svg_plus() . ' ' . esc_html__('Include', 'wp-compress-image-optimizer') . '</a></div>';
```

### ⚪ SSRF — `classes/preload_warmup.class.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -127 +127 @@
+        // FIX: wp_http_validate_url( $call ) + host allowlist before the request
         $call = wp_remote_post(self::$apiUrl, ['method' => 'POST', 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT, 'body' => ['action' => 'preloadPage', 'apikey' => get_option(WPS_IC_OPTIONS)['api_key'], 'single_url' => $url], 'timeout' => 10]);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:886` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -886 +886 @@
+        // FIX: wp_http_validate_url( $get ) + host allowlist before the request
         $get = wp_remote_get($url, $args);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:909` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -909 +909 @@
+                // FIX: wp_http_validate_url( $get ) + host allowlist before the request
                 $get = wp_remote_get($url, $args);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:1124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1124 +1124 @@
+            // FIX: wp_http_validate_url( $call ) + host allowlist before the request
             $call = wp_remote_post(self::$standaloneWarmup, ['method' => 'POST', 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT, 'body' => ['action' => $action, 'url' => $url, 'apikey' => get_option(WPS_IC_OPTIONS)['api_key'], 'id' => $id, 'critical' => 'true', 'test' => 'true'], 'timeout' => 120]);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:1204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1204 +1204 @@
+        // FIX: wp_http_validate_url( $call ) + host allowlist before the request
         $call = wp_remote_post(self::$apiUrl, ['timeout' => 5, 'blocking' => true, 'body' => ['id' => $id, 'url' => $url, 'apikey' => get_option(WPS_IC_OPTIONS)['api_key'], 'action' => 'doTestRemote'], 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:1232` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1232 +1232 @@
+        // FIX: wp_http_validate_url( $call ) + host allowlist before the request
         $call = wp_remote_post(self::$apiUrl, ['timeout' => 100, 'blocking' => true, 'body' => ['id' => $id, 'url' => $url, 'apikey' => get_option(WPS_IC_OPTIONS)['api_key'], 'action' => 'doTest'], 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚪ XSS — `classes/preload_warmup.class.php:1257` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1257 +1257 @@
+            // FIX: esc_html( $apiUrl )   /* or esc_attr / wp_kses_post depending on context */
             wp_send_json_error([self::$apiUrl, ['id' => $id, 'url' => $url, 'action' => 'doTest']], print_r($call, true)); // (v7.10.04) SECURITY: removed api_key from error output
```

### ⚪ SSRF — `classes/preload_warmup.class.php:1285` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1285 +1285 @@
+        // FIX: wp_http_validate_url( $call ) + host allowlist before the request
         $call = wp_remote_post(self::$apiUrl, ['timeout' => 100, 'blocking' => true, 'body' => ['id' => $id, 'url' => $url, 'apikey' => get_option(WPS_IC_OPTIONS)['api_key'], 'action' => 'doTestLCP'], 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚪ SSRF — `classes/preload_warmup.class.php:1444` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/preload_warmup.class.php
+++ b/classes/preload_warmup.class.php
@@ -1444 +1444 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_request($url, $args);
```

### ⚪ OPEN_REDIRECT — `fixCss.php:56` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -56 +56 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $cssUrl, home_url() ) )
   header('Location: ' . $cssUrl, 302);
```

### ⚪ HEADER_INJECTION — `fixCss.php:56` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -56 +56 @@
+  // FIX: strip CR/LF and sanitize before header( $cssUrl )
   header('Location: ' . $cssUrl, 302);
```

### ⚪ OPEN_REDIRECT — `fixCss.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -177 +177 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $cssUrl, home_url() ) )
 header('Location: ' . $cssUrl, 302);
```

### ⚪ HEADER_INJECTION — `fixCss.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fixCss.php
+++ b/fixCss.php
@@ -177 +177 @@
+// FIX: strip CR/LF and sanitize before header( $cssUrl )
 header('Location: ' . $cssUrl, 302);
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/ajax.class.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_pull_drain_loop`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpc_v2_pull_drain_loop_handler() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/ajax.class.php:186` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_pull_drain_loop`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpc_v2_pull_drain_loop_handler() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-capabilities.php:707` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_lazy_v2_drain`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_lazy_v2_drain_ajax() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-capabilities.php:706` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_lazy_v2_drain`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_lazy_v2_drain_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-config-sync.php:1876` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_asset_mime_probe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_asset_mime_probe_handler() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpc_asset_mime'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-config-sync.php:1877` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_asset_mime_probe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_asset_mime_probe_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_inspect_settings`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler wpc_v2_ajax_lazy_inspect_settings() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:236` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_patch_setting`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler wpc_v2_ajax_lazy_patch_setting() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:343` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_set_local_mirror`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_ajax_lazy_set_local_mirror() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:394` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_inspect_settings`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_ajax_lazy_inspect_settings() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:771` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_backfill_postmeta`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_ajax_lazy_backfill_postmeta() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:846` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_inspect_disk`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_ajax_lazy_inspect_disk() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:998` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_lazy_force_drain`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_ajax_lazy_force_drain() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:168` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_inspect_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax wpc_v2_ajax_lazy_inspect_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:235` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_patch_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax wpc_v2_ajax_lazy_patch_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:342` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_set_local_mirror`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_ajax_lazy_set_local_mirror() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:393` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_inspect_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_ajax_lazy_inspect_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:770` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_backfill_postmeta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_ajax_lazy_backfill_postmeta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-lazy-test-setup.php:997` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_lazy_force_drain`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_ajax_lazy_force_drain() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-rendered-width-beacon.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpc_v2_rw_beacon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpc_v2_rw_beacon_receive() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpc_rw_beacon'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/v2/v2-rendered-width-beacon.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpc_v2_rw_beacon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpc_v2_rw_beacon_receive() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `addons/v2/v2-lazy-test-setup.php:1087` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-lazy-test-setup.php
+++ b/addons/v2/v2-lazy-test-setup.php
@@ -1087 +1087 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_get($orch_url, [
```

### ⚫ SSRF — `addons/legacy/compress.php:4787` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/legacy/compress.php
+++ b/addons/legacy/compress.php
@@ -4787 +4787 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, array('timeout' => 30, 'sslverify' => false));
```

### ⚫ SSRF — `addons/legacy/compress.php:5062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/legacy/compress.php
+++ b/addons/legacy/compress.php
@@ -5062 +5062 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url, ['timeout' => 20]);
```

### ⚫ SSRF — `classes/mainwp.class.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/mainwp.class.php
+++ b/classes/mainwp.class.php
@@ -42 +42 @@
+// FIX: wp_http_validate_url( $get ) + host allowlist before the request
 $get = wp_remote_get($uri, ['timeout' => 45, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ SSRF — `classes/mu.class.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/mu.class.php
+++ b/classes/mu.class.php
@@ -323 +323 @@
+// FIX: wp_http_validate_url( $call ) + host allowlist before the request
 $call = wp_remote_get($verify_cname_dns, ['timeout' => 60, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ SSRF — `classes/mu.class.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/mu.class.php
+++ b/classes/mu.class.php
@@ -338 +338 @@
+// FIX: wp_http_validate_url( $call ) + host allowlist before the request
 $call = wp_remote_get($url, ['timeout' => 60, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ SSRF — `classes/mu.class.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/mu.class.php
+++ b/classes/mu.class.php
@@ -343 +343 @@
+// FIX: wp_http_validate_url( $call ) + host allowlist before the request
 $call = wp_remote_get($url, ['timeout' => 60, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ SSRF — `classes/mu.class.php:982` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/mu.class.php
+++ b/classes/mu.class.php
@@ -982 +982 @@
+// FIX: wp_http_validate_url( $get ) + host allowlist before the request
 $get = wp_remote_get('https://app.wpcompress.com/?token=' . $token . '&site_url=' . $site_url, ['timeout' => 10]);
```

### ⚫ SSRF — `templates/admin/advanced_settings_v4.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/admin/advanced_settings_v4.php
+++ b/templates/admin/advanced_settings_v4.php
@@ -81 +81 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://mc-6463k17ku1.bunny.run/critical', array('headers' => array('Content-Type' => 'application/json',), 'body' => json_encode(array('url' => $page . '?criticalCombine=true&wpc-hash=' . time(),)), 'method' => 'POST', 'timeout' => 15, 'blocking' => true,));
```

### ⚫ LFI — `addons/legacy/compress.php:1427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/legacy/compress.php
+++ b/addons/legacy/compress.php
@@ -1427 +1427 @@
+        // FIX: use an allowlist; validate_file($bgswap_raw_peek) and restrict to a known base dir
         $bgswap_raw_peek = file_get_contents('php://input');
```

### ⚫ LFI — `addons/legacy/compress.php:1472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/legacy/compress.php
+++ b/addons/legacy/compress.php
@@ -1472 +1472 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents('php://input');
```

### ⚫ LFI — `api/v2/bg_swap.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/v2/bg_swap.php
+++ b/api/v2/bg_swap.php
@@ -21 +21 @@
+// FIX: use an allowlist; validate_file($body_raw) and restrict to a known base dir
 $body_raw = file_get_contents('php://input');
```

### ⚫ LFI — `api/v2/bg_swap_announce.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/v2/bg_swap_announce.php
+++ b/api/v2/bg_swap_announce.php
@@ -26 +26 @@
+// FIX: use an allowlist; validate_file($body_raw) and restrict to a known base dir
 $body_raw = file_get_contents('php://input');
```

### ⚫ LFI — `api/v2/bg_swap_batch.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/v2/bg_swap_batch.php
+++ b/api/v2/bg_swap_batch.php
@@ -29 +29 @@
+// FIX: use an allowlist; validate_file($body_raw) and restrict to a known base dir
 $body_raw = file_get_contents('php://input');
```

### ⚫ LFI — `api/v2/health.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/v2/health.php
+++ b/api/v2/health.php
@@ -46 +46 @@
+    // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
     $raw = file_get_contents('php://input');
```

### ⚫ SSRF — `wp-compress-core.php:2697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-compress-core.php
+++ b/wp-compress-core.php
@@ -2697 +2697 @@
+            // FIX: wp_http_validate_url( $get ) + host allowlist before the request
             $get = wp_remote_get($uri, ['timeout' => 5, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ SSRF — `wp-compress-core.php:4639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-compress-core.php
+++ b/wp-compress-core.php
@@ -4639 +4639 @@
+    // FIX: wp_http_validate_url( $get ) + host allowlist before the request
     $get = wp_remote_get($uri, ['timeout' => 5, 'sslverify' => false, 'user-agent' => WPS_IC_API_USERAGENT]);
```

### ⚫ XSS — `addons/cdn/rewriteLogic.php:6340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/cdn/rewriteLogic.php
+++ b/addons/cdn/rewriteLogic.php
@@ -6340 +6340 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             return esc_html(print_r([$_POST, $_GET, wp_doing_ajax(), self::$isAjax, $image[0]], true));
```

### ⚫ XSS — `addons/v2/v2-config-sync.php:2140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/v2/v2-config-sync.php
+++ b/addons/v2/v2-config-sync.php
@@ -2140 +2140 @@
+                // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                 <span style="color:#646970;margin-left:8px;">Status: <strong style="color:<?php echo $enabled ? '#00855a' : '#646970'; ?>;"><?php echo esc_html($status_label); ?></strong></span>
```

---

```
======================================
Round Summary

Target:          wp-compress-image-optimizer
Version:         7.10.09
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      69  FalsePositives(x-verified): 19
Root Cause:      echo $submitted;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
