# Vulnerability Scan Report — `simple-jwt-login` v3.6.8

- Generated: 2026-08-11 05:54:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `010c3f5550104afd39e4f98801d0b13c7777bd0666ae338281d1a3498634133e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `views/layout.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout.php
+++ b/views/layout.php
@@ -131 +131 @@
+                    // FIX: esc_html( $saved )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="<?php echo $saved ? 'updated' : 'error' ?> notice my-acf-notice is-dismissible m-0">
```

## Cross-verified false positives

### ⚫ LFI — `src/Libraries/ParseRequest.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Libraries/ParseRequest.php
+++ b/src/Libraries/ParseRequest.php
@@ -49 +49 @@
+        // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
         $content = file_get_contents('php://input');
```

### ⚫ LFI — `src/Libraries/ParseRequest.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Libraries/ParseRequest.php
+++ b/src/Libraries/ParseRequest.php
@@ -69 +69 @@
+        // FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
         $stream = fopen('php://input', 'rb');
```

### ⚫ XSS — `simple-jwt-login.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-jwt-login.php
+++ b/simple-jwt-login.php
@@ -282 +282 @@
+            // FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo esc_html(__("OAuth Error: ", 'simple-jwt-login') . $_REQUEST['error']);?>
```

### ⚫ XSS — `views/general-view.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/general-view.php
+++ b/views/general-view.php
@@ -381 +381 @@
+            // FIX: esc_html( $_COOKIE['<b><?php echo esc_html($jwtSettings->getGeneralSettings()->getRequestKeyCookie()); ?></b>'] )   /* or esc_attr / wp_kses_post depending on context */
             $_COOKIE['<b><?php echo esc_html($jwtSettings->getGeneralSettings()->getRequestKeyCookie()); ?></b>']
```

---

```
======================================
Round Summary

Target:          simple-jwt-login
Version:         3.6.8
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      <div class="<?php echo $saved ? 'updated' : 'error' ?> notice my-acf-notice is-d
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
