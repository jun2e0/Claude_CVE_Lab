# Vulnerability Scan Report — `chaty` v3.5.9

- Generated: 2026-07-31 06:45:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9e5443e2fe6b5455881b99d4e737edf42cd602c41145d9a1b2d42e6f6a29dfb8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `admin/class-admin-base.php:1552` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1552 +1552 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $movefile  = wp_handle_upload($file, $overrides);
```

### 🔵 XSS — `admin/class-admin-base.php:1284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1284 +1284 @@
+                    // FIX: esc_html( $fp )   /* or esc_attr / wp_kses_post depending on context */
                     $fp        = fopen($file, "w") or die("Error Couldn't open for writing!");
```

### 🔵 LFI — `admin/class-admin-base.php:1284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1284 +1284 @@
+                    // FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
                     $fp        = fopen($file, "w") or die("Error Couldn't open for writing!");
```

### 🔵 SSRF — `admin/class-admin-base.php:1331` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1331 +1331 @@
+                    // FIX: wp_http_validate_url( $file_content ) + host allowlist before the request
                     $file_content = wp_remote_get($file);
```

### 🔵 HEADER_INJECTION — `admin/class-admin-base.php:1332` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1332 +1332 @@
+                    // FIX: strip CR/LF and sanitize before header( $file )
                     header("Content-Disposition: attachment; filename=".basename($file));
```

### 🔵 HEADER_INJECTION — `admin/class-admin-base.php:1333` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1333 +1333 @@
+                    // FIX: strip CR/LF and sanitize before header( $file )
                     header("Content-Length: ".filesize($file));
```

### 🔵 LFI — `admin/class-admin-base.php:1335` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1335 +1335 @@
+                    // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
                     readfile($file);
```

### 🔵 FILE_DELETE — `admin/class-admin-base.php:1337` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1337 +1337 @@
+                    // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                     unlink($file);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-base.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:chaty_update_popup_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_popup_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-base.php:90` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_channel_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_channel_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-email-signup.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:chaty_update_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-frontend.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:chaty_front_form_save_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler chaty_front_form_save_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['chaty_widget_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-frontend.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:chaty_front_form_save_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax chaty_front_form_save_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `admin/class-admin-base.php:1337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin-base.php
+++ b/admin/class-admin-base.php
@@ -1337 +1337 @@
+                    // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
                     unlink($file);
```

### ⚫ XSS — `views/admin/email-signup.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/email-signup.php
+++ b/views/admin/email-signup.php
@@ -387 +387 @@
-                <input type="email" value="<?php echo esc_attr($email) ?>" name="chaty_update_email" id="chaty_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'chaty') ?>" required>  
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
+                <input type="email" value="<?php echo esc_attr($email) ?>" name="chaty_update_email" id="chaty_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'chaty') ?>" required>
```

---

```
======================================
Round Summary

Target:          chaty
Version:         3.5.9
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      $movefile  = wp_handle_upload($file, $overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
