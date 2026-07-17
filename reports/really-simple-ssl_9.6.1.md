# Vulnerability Scan Report — `really-simple-ssl` v9.6.1

- Generated: 2026-07-17 02:26:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `77e0f8e833b76a3a813df65fd8374c5f025633afd3705caef4513d5a7dd01d91`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `ssl-test-page.php:14` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ssl-test-page.php
+++ b/ssl-test-page.php
@@ -14 +14 @@
+// FIX: esc_html( $_SERVER['HTTPS'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '#SERVER-HTTPS-ON#' . ' (' . htmlentities( $_SERVER['HTTPS'], ENT_QUOTES, 'UTF-8' ) . ')<br>';
```

### 🟡 XSS — `upgrade/upgrade-to-pro.php:482` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/upgrade/upgrade-to-pro.php
+++ b/upgrade/upgrade-to-pro.php
@@ -482 +482 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 XSS — `upgrade/upgrade-to-pro.php:675` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/upgrade/upgrade-to-pro.php
+++ b/upgrade/upgrade-to-pro.php
@@ -675 +675 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### ⚪ OPEN_REDIRECT — `class-front-end.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-front-end.php
+++ b/class-front-end.php
@@ -64 +64 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				wp_redirect( $redirect_url, 301 );
```

### ⚪ OPEN_REDIRECT — `class-front-end.php:87` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-front-end.php
+++ b/class-front-end.php
@@ -87 +87 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				wp_redirect( $redirect_url, 301, 'WordPress - Really Simple Security' );
```

### ⚪ LFI — `core/app/Support/Helpers/Storages/RequestStorage.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/app/Support/Helpers/Storages/RequestStorage.php
+++ b/core/app/Support/Helpers/Storages/RequestStorage.php
@@ -38 +38 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = file_get_contents('php://input');
```

## Cross-verified false positives

### ⚫ XSS — `assets/templates/passkey/login.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/templates/passkey/login.php
+++ b/assets/templates/passkey/login.php
@@ -5 +5 @@
+            // FIX: esc_html( $_POST['log'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" name="log" id="user_login" class="input" value="<?php echo isset($_POST['log']) ? esc_attr($_POST['log']) : ''; ?>" size="20" />
```

### ⚫ XSS — `assets/templates/passkey/login.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/templates/passkey/login.php
+++ b/assets/templates/passkey/login.php
@@ -18 +18 @@
+            // FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="redirect_to" value="<?php echo esc_attr(isset($_REQUEST['redirect_to']) ? $_REQUEST['redirect_to'] : home_url()); ?>" />
```

---

```
======================================
Round Summary

Target:          really-simple-ssl
Version:         9.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      echo '#SERVER-HTTPS-ON#' . ' (' . htmlentities( $_SERVER['HTTPS'], ENT_QUOTES, '
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
