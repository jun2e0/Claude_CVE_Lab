# Vulnerability Scan Report — `mapsvg-lite-interactive-vector-maps` v8.15.0

- Generated: 2026-09-02 04:06:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b2a55c4a53aa4d800a2e0812149e340fc73ce9d737dc167f2883b0ac164abbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 10 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `php/Router.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/php/Router.php
+++ b/php/Router.php
@@ -31 +31 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/shortcode/' . rawurlencode($legacy)), 301);
```

### ⚫ OPEN_REDIRECT — `php/Router.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/php/Router.php
+++ b/php/Router.php
@@ -36 +36 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/post/' . rawurlencode($legacy)), 301);
```

### ⚫ OPEN_REDIRECT — `trunk/php/Router.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/trunk/php/Router.php
+++ b/trunk/php/Router.php
@@ -31 +31 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/shortcode/' . rawurlencode($legacy)), 301);
```

### ⚫ OPEN_REDIRECT — `trunk/php/Router.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/trunk/php/Router.php
+++ b/trunk/php/Router.php
@@ -36 +36 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $legacy, home_url() ) )
 					wp_redirect(home_url('/_mapsvg/post/' . rawurlencode($legacy)), 301);
```

### ⚫ HEADER_INJECTION — `php/Domain/DownloadSvg/download.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Domain/DownloadSvg/download.php
+++ b/php/Domain/DownloadSvg/download.php
@@ -9 +9 @@
+// FIX: strip CR/LF and sanitize before header( $_POST['svg_title'] )
 header("Content-Disposition: attachment; filename=".$_POST['svg_title'].".svg");
```

### ⚫ XSS — `php/Domain/DownloadSvg/download.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/Domain/DownloadSvg/download.php
+++ b/php/Domain/DownloadSvg/download.php
@@ -10 +10 @@
+// FIX: esc_html( $_POST['svg_file'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $_POST['svg_file'];
```

### ⚫ HEADER_INJECTION — `trunk/php/Domain/DownloadSvg/download.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/DownloadSvg/download.php
+++ b/trunk/php/Domain/DownloadSvg/download.php
@@ -9 +9 @@
+// FIX: strip CR/LF and sanitize before header( $_POST['svg_title'] )
 header("Content-Disposition: attachment; filename=".$_POST['svg_title'].".svg");
```

### ⚫ XSS — `trunk/php/Domain/DownloadSvg/download.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/DownloadSvg/download.php
+++ b/trunk/php/Domain/DownloadSvg/download.php
@@ -10 +10 @@
+// FIX: esc_html( $_POST['svg_file'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $_POST['svg_file'];
```

### ⚫ XSS — `php/Domain/Shortcode/blank-template.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Domain/Shortcode/blank-template.php
+++ b/php/Domain/Shortcode/blank-template.php
@@ -2 +2 @@
+    // FIX: esc_html( $_GET['mapsvg_shortcode_inline'] )   /* or esc_attr / wp_kses_post depending on context */
     echo do_shortcode(sanitize_text_field(wp_unslash($_GET['mapsvg_shortcode_inline']))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
```

### ⚫ XSS — `trunk/php/Domain/Shortcode/blank-template.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Domain/Shortcode/blank-template.php
+++ b/trunk/php/Domain/Shortcode/blank-template.php
@@ -2 +2 @@
+    // FIX: esc_html( $_GET['mapsvg_shortcode_inline'] )   /* or esc_attr / wp_kses_post depending on context */
     echo do_shortcode(sanitize_text_field(wp_unslash($_GET['mapsvg_shortcode_inline']))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
```

---

```
======================================
Round Summary

Target:          mapsvg-lite-interactive-vector-maps
Version:         8.15.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 10
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
