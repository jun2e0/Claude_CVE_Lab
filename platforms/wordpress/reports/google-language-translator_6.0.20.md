# Vulnerability Scan Report — `google-language-translator` v6.0.20

- Generated: 2026-07-28 14:28:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1efd5d8e1e03c022132e2e0a28b014be20fad8b61dac0fffc88c5f51c1512165`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `google-language-translator.php:2243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/google-language-translator.php
+++ b/google-language-translator.php
@@ -2243 +2243 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "var glt_request_uri = '".addslashes($_SERVER['REQUEST_URI'])."';";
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

### ⚫ SSRF — `url_addon/gtranslate.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, semgrep) agree tainted input reaches curl_setopt_url with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/url_addon/gtranslate.php
+++ b/url_addon/gtranslate.php
@@ -145 +145 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, $page_url);
```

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

### ⚫ XSS — `google-language-translator.php:2294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-language-translator.php
+++ b/google-language-translator.php
@@ -2294 +2294 @@
+                            // FIX: esc_html( $href )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<link rel="alternate" hreflang="he" href="'.esc_url($href).'" />'."\n";
```

### ⚫ XSS — `google-language-translator.php:2296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-language-translator.php
+++ b/google-language-translator.php
@@ -2296 +2296 @@
+                            // FIX: esc_html( $href )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<link rel="alternate" hreflang="jv" href="'.esc_url($href).'" />'."\n";
```

### ⚫ XSS — `google-language-translator.php:2298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-language-translator.php
+++ b/google-language-translator.php
@@ -2298 +2298 @@
+                            // FIX: esc_html( $lang )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<link rel="alternate" hreflang="'.$lang.'" href="'.esc_url($href).'" />'."\n";
```

---

```
======================================
Round Summary

Target:          google-language-translator
Version:         6.0.20
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      echo "var glt_request_uri = '".addslashes($_SERVER['REQUEST_URI'])."';";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
