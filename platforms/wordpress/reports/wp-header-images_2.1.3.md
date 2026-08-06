# Vulnerability Scan Report — `wp-header-images` v2.1.3

- Generated: 2026-08-06 06:50:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `031577e1c6263c494ee10e47b043752a855b4888ca50853e3b844623591ff84f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/gluri-slider-support.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/gluri-slider-support.php
+++ b/inc/gluri-slider-support.php
@@ -36 +36 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'wphi_gluri_slider', sanitize_wphi_data($_POST['wphi_gluri_slider']));
```

### 🔵 OPTIONS_WRITE — `inc/gluri-slider-support.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/gluri-slider-support.php
+++ b/inc/gluri-slider-support.php
@@ -40 +40 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'wphi_header_videos', sanitize_wphi_data($_POST['header_videos']));
```

### 🔵 OPTIONS_WRITE — `inc/wphi-settings.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -56 +56 @@
+			   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			   update_option( 'wphi_styling', sanitize_wphi_data($_POST['wphi_styling']));
```

### 🔵 OPTIONS_WRITE — `inc/wphi-settings.php:79` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -79 +79 @@
+			   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			   update_option( 'wp_header_images', sanitize_wphi_data($_POST['header_images']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1022` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wphi_update_sidebar_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wphi_update_sidebar_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/wphi-settings.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -125 +125 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form id="wphi-headers-section" class="nav-tab-content" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" method="post">
```

### ⚫ XSS — `inc/wphi-settings.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -126 +126 @@
+// FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="wphi_tab" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `inc/wphi-settings.php:327` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -327 +327 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form class="nav-tab-content hide styling" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>" method="post">
```

### ⚫ XSS — `inc/wphi-settings.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -328 +328 @@
+// FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="wphi_tab" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `inc/wphi-settings.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -538 +538 @@
+    // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="wphi_tab" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `inc/wphi-settings.php:573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -573 +573 @@
-	<form class="templates" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" method="post"> 
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
+	<form class="templates" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" method="post">
```

### ⚫ XSS — `inc/wphi-settings.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -575 +575 @@
+    // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="wphi_tab" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `inc/wphi-settings.php:730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -730 +730 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form class="nav-tab-content hide post_types_wrapper" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" method="post">
```

### ⚫ XSS — `inc/wphi-settings.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wphi-settings.php
+++ b/inc/wphi-settings.php
@@ -731 +731 @@
+// FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="wphi_tab" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

---

```
======================================
Round Summary

Target:          wp-header-images
Version:         2.1.3
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 9
Root Cause:      update_option( 'wphi_gluri_slider', sanitize_wphi_data($_POST['wphi_gluri_slider
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
