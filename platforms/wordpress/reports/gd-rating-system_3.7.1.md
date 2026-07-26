# Vulnerability Scan Report — `gd-rating-system` v3.7.1

- Generated: 2026-07-26 14:13:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5374f7a47164ca0bc3a50789914d31da60fdb4fa292b083fa6d439d4568aae9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `d4plib/functions/d4p.file-download.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/d4plib/functions/d4p.file-download.php
+++ b/d4plib/functions/d4p.file-download.php
@@ -151 +151 @@
+// FIX: esc_html( $fp )   /* or esc_attr / wp_kses_post depending on context */
 echo fread($fp, $buffer);
```

### 🟡 XSS — `forms/log.php:21` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/forms/log.php
+++ b/forms/log.php
@@ -21 +21 @@
+// FIX: esc_html( $_status )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" value="<?php echo $_status; ?>" name="status"/>
```

### 🟢 OPEN_REDIRECT — `core/admin/postback.php:188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/core/admin/postback.php
+++ b/core/admin/postback.php
@@ -188 +188 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url . '&message=' . $message );
```

### 🔵 LFI — `core/admin/postback.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/admin/postback.php
+++ b/core/admin/postback.php
@@ -118 +118 @@
+				// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 				$raw  = file_get_contents( $_FILES['import_file']['tmp_name'] );
```

### 🔵 DESERIALIZE — `core/admin/postback.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/admin/postback.php
+++ b/core/admin/postback.php
@@ -119 +119 @@
+				// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 				$data = maybe_unserialize( $raw );
```

### 🔵 XSS — `rating/core.ajax.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/rating/core.ajax.php
+++ b/rating/core.ajax.php
@@ -179 +179 @@
+			// FIX: esc_html( $request )   /* or esc_attr / wp_kses_post depending on context */
 			$request->render->args->echo = false;
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `d4plib/d4p.wp.php:512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/d4plib/d4p.wp.php
+++ b/d4plib/d4p.wp.php
@@ -512 +512 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
         wp_redirect($_SERVER['REQUEST_URI']);
```

---

```
======================================
Round Summary

Target:          gd-rating-system
Version:         3.7.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      echo fread($fp, $buffer);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
