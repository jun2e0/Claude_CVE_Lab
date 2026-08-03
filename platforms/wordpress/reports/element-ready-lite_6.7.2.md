# Vulnerability Scan Report — `element-ready-lite` v6.7.2

- Generated: 2026-08-03 10:39:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b59f3d67e0790672cb6a6dfcce6bb8bd452bbc8bf4a648954e9bf1179ce62bd8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/Base/Media/Unsplash/Panel.php:55` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Base/Media/Unsplash/Panel.php
+++ b/inc/Base/Media/Unsplash/Panel.php
@@ -55 +55 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($image, array('timeout' => 180));
```

### 🟡 FILE_UPLOAD — `inc/Base/Media/Unsplash/Panel.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Base/Media/Unsplash/Panel.php
+++ b/inc/Base/Media/Unsplash/Panel.php
@@ -60 +60 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload           = wp_upload_bits($filename, null, $bits);
```

### 🟢 SSRF — `inc/Modules/TemplateLibrary/base/Templates_Lib.php:406` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Modules/TemplateLibrary/base/Templates_Lib.php
+++ b/inc/Modules/TemplateLibrary/base/Templates_Lib.php
@@ -406 +406 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/dashboard/page.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:element_ready_components_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax element_ready_components_options_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/dashboard/page.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:element_ready_modules_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax element_ready_modules_options_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Modules/Menu_Builder/Base/Menu_Settings.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:element_ready_mega_menu_activation_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_megamenu_activate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Modules/Menu_Builder/Base/Menu_Settings.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:element_ready_mega_menu_current_item_id_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_current_item_id_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Modules/Menu_Builder/Base/Menu_Settings.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:element_ready_mega_menu_current_item_settings_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_current_item_setting_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/Modules/Header_Footer/Settings/Page.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Modules/Header_Footer/Settings/Page.php
+++ b/inc/Modules/Header_Footer/Settings/Page.php
@@ -53 +53 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(esc_url_raw($_SERVER["HTTP_REFERER"] ?? ''));
```

### ⚫ OPEN_REDIRECT — `inc/Modules/Header_Footer/Settings/Page.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Modules/Header_Footer/Settings/Page.php
+++ b/inc/Modules/Header_Footer/Settings/Page.php
@@ -57 +57 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(esc_url_raw($_SERVER["HTTP_REFERER"] ?? ''));
```

### ⚫ OPEN_REDIRECT — `inc/Modules/Header_Footer/Settings/Page.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Modules/Header_Footer/Settings/Page.php
+++ b/inc/Modules/Header_Footer/Settings/Page.php
@@ -67 +67 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(esc_url_raw($_SERVER["HTTP_REFERER"] ?? ''));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -193 +193 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -197 +197 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -201 +201 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -254 +254 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -258 +258 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -312 +312 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -316 +316 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

### ⚫ OPEN_REDIRECT — `inc/dashboard/page.php:320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/dashboard/page.php
+++ b/inc/dashboard/page.php
@@ -320 +320 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER["HTTP_REFERER"] ?? '')));
```

---

```
======================================
Round Summary

Target:          element-ready-lite
Version:         6.7.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 11
Root Cause:      $response = wp_remote_get($image, array('timeout' => 180));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
