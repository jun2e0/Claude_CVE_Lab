# Vulnerability Scan Report — `download-media-library` v0.2.1

- Generated: 2026-12-12 11:20:44Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0b9db76c0afba5e4eadf4ea876b744b49957a4c5fdad3c380c381081d03f47d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `download-media-library-admin.php:147` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/download-media-library-admin.php
+++ b/download-media-library-admin.php
@@ -147 +147 @@
+	// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 	echo $html;
```

### ⚪ HEADER_INJECTION — `download-media-library-admin.php:88` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/download-media-library-admin.php
+++ b/download-media-library-admin.php
@@ -88 +88 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_HOST'] )
 		header("Location: http://".$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI']."&error=no-files");
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `download-media-library-admin.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/download-media-library-admin.php
+++ b/download-media-library-admin.php
@@ -88 +88 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_HOST'], home_url() ) )
 		header("Location: http://".$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI']."&error=no-files");
```

---

```
======================================
Round Summary

Target:          download-media-library
Version:         0.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $html;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
