# Vulnerability Scan Report — `crm-perks-forms` v1.1.8

- Generated: 2026-07-17 05:17:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7054d52b376c42d31d636ee8965576dea54de87f1847e38ad8c377da5fae657c`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/admin-pages.php:647` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin-pages.php
+++ b/includes/admin-pages.php
@@ -647 +647 @@
+// FIX: use an allowlist; validate_file($img_data) and restrict to a known base dir
 $img_data = base64_encode(file_get_contents($img_file));
```

### 🔵 FILE_UPLOAD — `includes/admin-pages.php:980` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin-pages.php
+++ b/includes/admin-pages.php
@@ -980 +980 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### ⚪ XSS — `includes/front-form.php:1717` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/front-form.php
+++ b/includes/front-form.php
@@ -1717 +1717 @@
-cfx_set_cookie('<?php echo $cookie_name ?>','<?php echo $submit?>',72000000); 
+// FIX: esc_html( $cookie_name )   /* or esc_attr / wp_kses_post depending on context */
+cfx_set_cookie('<?php echo $cookie_name ?>','<?php echo $submit?>',72000000);
```

### ⚪ HEADER_INJECTION — `includes/front-form.php:3018` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/front-form.php
+++ b/includes/front-form.php
@@ -3018 +3018 @@
+// FIX: strip CR/LF and sanitize before header( $cookie_name )
 setcookie($cookie_name,$submit+=1,time()+(3600*24),"/");
```

### ⚪ HEADER_INJECTION — `includes/front-form.php:3551` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/front-form.php
+++ b/includes/front-form.php
@@ -3551 +3551 @@
- setcookie('vx_user', $vx_id, time()+25920000, '/');   
+ // FIX: strip CR/LF and sanitize before header( $vx_id )
+ setcookie('vx_user', $vx_id, time()+25920000, '/');
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp/crmperks-notices.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cfx_form_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          crm-perks-forms
Version:         1.1.8
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $img_data = base64_encode(file_get_contents($img_file));
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
