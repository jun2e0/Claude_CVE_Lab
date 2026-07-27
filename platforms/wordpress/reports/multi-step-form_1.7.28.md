# Vulnerability Scan Report — `multi-step-form` v1.7.28

- Generated: 2026-07-27 01:59:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dafff0946aeb5bacff29669c6d736c4ac75d7b78750bdebb7c850d694d267fcf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/admin/partials/msf-troubleshooting.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/partials/msf-troubleshooting.php
+++ b/includes/admin/partials/msf-troubleshooting.php
@@ -73 +73 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 <b>Webserver:</b>  <?php echo $_SERVER['SERVER_SOFTWARE']; ?><br/>
```

### 🟡 SSRF — `includes/lib/msf-shortcode.class.php:301` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/msf-shortcode.class.php
+++ b/includes/lib/msf-shortcode.class.php
@@ -301 +301 @@
+// FIX: wp_http_validate_url( $remote ) + host allowlist before the request
 $remote = wp_remote_post(
```

### 🔵 FILE_UPLOAD — `includes/admin/msf-admin.class.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/msf-admin.class.php
+++ b/includes/admin/msf-admin.class.php
@@ -393 +393 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded = wp_handle_upload($_FILES['json-import'], $overrides);
```

### 🔵 LFI — `includes/admin/msf-admin.class.php:411` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/msf-admin.class.php
+++ b/includes/admin/msf-admin.class.php
@@ -411 +411 @@
+				// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 				$content = file_get_contents($uploaded['file']);
```

### 🔵 XSS — `includes/admin/msf-admin.class.php:598` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/msf-admin.class.php
+++ b/includes/admin/msf-admin.class.php
@@ -598 +598 @@
+				// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 				echo $json;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lib/msf-shortcode.class.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fw_upload_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler fw_upload_file() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['my_action_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lib/msf-shortcode.class.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fw_upload_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fw_upload_file() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          multi-step-form
Version:         1.7.28
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <b>Webserver:</b>  <?php echo $_SERVER['SERVER_SOFTWARE']; ?><br/>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
