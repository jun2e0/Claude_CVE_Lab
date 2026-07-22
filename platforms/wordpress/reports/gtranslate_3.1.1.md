# Vulnerability Scan Report — `gtranslate` v3.1.1

- Generated: 2026-07-22 12:37:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abd6a297f36dbd56b0d7bc672d40aa1b76be7289b55f281f4a9c45751f13bf33`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `gtranslate.php:2566` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches curl_exec with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2566 +2566 @@
+                    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                     $response = curl_exec($ch);
```

### 🟠 PATH_TRAVERSAL — `gtranslate.php:2571` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2571 +2571 @@
+                        // FIX: sanitize_file_name( basename( $response ) ) + base-dir containment check
                         file_put_contents(dirname(__FILE__) . '/url_addon/debug.txt', 'Response: ' . $response . "\n", FILE_APPEND);
```

### 🟠 SSRF — `gtranslate.php:2665` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches curl_exec with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2665 +2665 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = curl_exec($ch);
```

### 🟠 PATH_TRAVERSAL — `gtranslate.php:2670` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2670 +2670 @@
+                    // FIX: sanitize_file_name( basename( $response ) ) + base-dir containment check
                     file_put_contents(dirname(__FILE__) . '/url_addon/debug.txt', 'Response PDF: ' . $response . "\n", FILE_APPEND);
```

### 🟠 PATH_TRAVERSAL — `gtranslate.php:2696` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2696 +2696 @@
+                            // FIX: sanitize_file_name( basename( $html ) ) + base-dir containment check
                             file_put_contents(dirname(__FILE__) . '/url_addon/debug.txt', 'Translated PDF HTML: ' . $html . "\n", FILE_APPEND);
```

### 🟠 XSS — `url_addon/gtranslate.php:266` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -266 +266 @@
+    // FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
     echo gzencode($html);
```

### 🟠 XSS — `url_addon/gtranslate.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -268 +268 @@
+    // FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
     echo $html;
```

### ⚪ OPEN_REDIRECT — `gtranslate.php:2384` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2384 +2384 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $accept_language, home_url() ) )
             header('Location: ' . home_url() . '/' . $accept_language . '/');
```

### ⚪ HEADER_INJECTION — `gtranslate.php:2384` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2384 +2384 @@
+            // FIX: strip CR/LF and sanitize before header( $accept_language )
             header('Location: ' . home_url() . '/' . $accept_language . '/');
```

### ⚪ OPEN_REDIRECT — `gtranslate.php:2395` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2395 +2395 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $href, home_url() ) )
             header('Location: ' . $href);
```

### ⚪ HEADER_INJECTION — `gtranslate.php:2395` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2395 +2395 @@
+            // FIX: strip CR/LF and sanitize before header( $href )
             header('Location: ' . $href);
```

### ⚪ OPEN_REDIRECT — `url_addon/gtranslate.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -38 +38 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $page_url, home_url() ) )
     header('Location: ' . $page_url, true, 301);
```

### ⚪ HEADER_INJECTION — `url_addon/gtranslate.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -38 +38 @@
+    // FIX: strip CR/LF and sanitize before header( $page_url )
     header('Location: ' . $page_url, true, 301);
```

### ⚪ HEADER_INJECTION — `url_addon/gtranslate.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -236 +236 @@
+        // FIX: strip CR/LF and sanitize before header( $header )
         header($header, false);
```

## Cross-verified false positives

### ⚫ LFI — `url_addon/gtranslate.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -175 +175 @@
+            // FIX: use an allowlist; validate_file($ch) and restrict to a known base dir
             curl_setopt($ch, CURLOPT_POSTFIELDS, file_get_contents('php://input'));
```

### ⚫ LFI — `url_addon/gtranslate.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -181 +181 @@
+        // FIX: use an allowlist; validate_file($ch) and restrict to a known base dir
         curl_setopt($ch, CURLOPT_INFILE, fopen('php://input', 'r'));
```

### ⚫ XSS — `gtranslate.php:2308` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2308 +2308 @@
+                    // FIX: esc_html( $href )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<link rel="alternate" hreflang="he" href="'.esc_url($href).'" />'."\n";
```

### ⚫ XSS — `gtranslate.php:2310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2310 +2310 @@
+                    // FIX: esc_html( $href )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<link rel="alternate" hreflang="jv" href="'.esc_url($href).'" />'."\n";
```

### ⚫ XSS — `gtranslate.php:2312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtranslate.php
+++ b/gtranslate.php
@@ -2312 +2312 @@
+                    // FIX: esc_html( $lang )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<link rel="alternate" hreflang="'.esc_attr($lang).'" href="'.esc_url($href).'" />'."\n";
```

---

```
======================================
Round Summary

Target:          gtranslate
Version:         3.1.1
Finding:         ssrf via curl_exec
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 5
Root Cause:      $response = curl_exec($ch);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
