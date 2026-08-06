# Vulnerability Scan Report — `updraftcentral` v0.8.32

- Generated: 2026-08-06 02:31:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `116d7c21b4428db3786387e0a3e60ec61774e162c0245f4c820923d643b030e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `pages/dashboard.php:18` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/pages/dashboard.php
+++ b/pages/dashboard.php
@@ -18 +18 @@
+// FIX: use an allowlist; validate_file($action_command) and restrict to a known base dir
 require_once UD_CENTRAL_DIR.'/actions/'.$action_command.'.php';
```

### 🟠 LFI — `site-management.php:149` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/site-management.php
+++ b/site-management.php
@@ -149 +149 @@
+		// FIX: use an allowlist; validate_file($_POST['updraftcentral_action']) and restrict to a known base dir
 		if (!empty($_POST['updraftcentral_action']) && 'receive_key' == $_POST['updraftcentral_action']) { //phpcs:ignore WordPress.Security - does not require a nonce as the encryption key itself has to be valid for anything to work
```

### ⚪ XSS — `templates/handlebars-compiler.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/handlebars-compiler.php
+++ b/templates/handlebars-compiler.php
@@ -5 +5 @@
+// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty($_SERVER['HTTP_HOST']) || !empty($_SERVER['SERVER_NAME'])) die('This script is for running from the command-line, not via a browser');
```

### 🔶 FILE_UPLOAD — `templates/handlebars-compiler.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:templates\handlebars-compiler.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `pages/dashboard.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/dashboard.php
+++ b/pages/dashboard.php
@@ -33 +33 @@
+// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 if (false !== $action->check_nonce && isset($_REQUEST['nonce']) && !wp_verify_nonce(sanitize_text_field(wp_unslash($_REQUEST['nonce'])), $action->check_nonce)) die('Security check');
```

### ⚫ XSS — `site-management.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/site-management.php
+++ b/site-management.php
@@ -786 +786 @@
+		// FIX: esc_html( $_REQUEST['subaction'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_REQUEST['subaction']) || empty($_REQUEST['nonce']) || empty($_REQUEST['component']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_REQUEST['nonce'])), 'updraftcentral_dashboard_nonce')) die('Security check');
```

---

```
======================================
Round Summary

Target:          updraftcentral
Version:         0.8.32
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      require_once UD_CENTRAL_DIR.'/actions/'.$action_command.'.php';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
