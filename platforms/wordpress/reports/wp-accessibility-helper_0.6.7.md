# Vulnerability Scan Report — `wp-accessibility-helper` v0.6.7

- Generated: 2026-11-09 10:47:49Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a95fe2cd897a89cf72f1f6d2a9262acc87cf7a0175f83913879a817bbd38df2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 18 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 40 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:22` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -22 +22 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_hide_on_mobile', $wah_hide_on_mobile );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -26 +26 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_left_side', $wah_left_side );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -40 +40 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_remove_styles_setup', $remove_styles_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -47 +47 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_contrast_setup', $contrast_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -54 +54 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_enable_custom_contrast', $contrast_custom );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -61 +61 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_underline_links_setup', $underline_links_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -68 +68 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_role_links_setup', $role_links_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:72` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -72 +72 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_remove_link_titles', $remove_link_titles );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -87 +87 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_greyscale_enable', $wah_greyscale_enable );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -91 +91 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_darktheme_enable', $wah_darktheme_enable );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -95 +95 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_highlight_links_enable', $wah_highlight_links_enable );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -102 +102 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_invert_enable', $wah_invert_enable );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -109 +109 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_remove_animations_setup', $wah_remove_animations_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:116` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -116 +116 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_readable_fonts_setup', $wah_readable_fonts_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -127 +127 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_skiplinks_setup', $wah_skiplinks_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -131 +131 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_keyboard_navigation_setup', $wah_keyboard_navigation_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:138` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -138 +138 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_lights_off_setup', $wah_lights_off_setup );
```

### 🔵 OPTIONS_WRITE — `admin/pages/wah-admin.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-admin.php
+++ b/admin/pages/wah-admin.php
@@ -148 +148 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'wah_custom_logo_position', $wah_custom_logo_position );
```

## Cross-verified false positives

### ⚫ XSS — `admin/pages/wah-landmark.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/wah-landmark.php
+++ b/admin/pages/wah-landmark.php
@@ -177 +177 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form name="oscimp_form" method="post" action="<?php echo esc_url( admin_url( 'admin.php?page=' . $_GET['page'] ) ); ?>">
```

---

```
======================================
Round Summary

Target:          wp-accessibility-helper
Version:         0.6.7
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      18  FalsePositives(x-verified): 1
Root Cause:      update_option( 'wah_hide_on_mobile', $wah_hide_on_mobile );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
