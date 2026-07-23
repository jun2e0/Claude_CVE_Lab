# Vulnerability Scan Report — `related-posts-for-wp` v2.3.0

- Generated: 2026-07-23 12:15:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce03119c425943a763369052383646ff202f83883284b93fdd1d5523334dc2f4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 5 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `classes/class-nag-manager.php:138` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-nag-manager.php
+++ b/classes/class-nag-manager.php
@@ -138 +138 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 				wp_redirect( $redirect_url );
```

### 🔵 XSS — `classes/hooks/class-hook-page-install.php:114` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/hooks/class-hook-page-install.php
+++ b/classes/hooks/class-hook-page-install.php
@@ -114 +114 @@
+					// FIX: esc_html( $step )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<li id='step-bar-" . $step . "'" . ( ( $cur_step == $step ) ? " class='step-bar-active'" : "" ) . "><span>" . $step . '. ' . $label . "</span></li>" . PHP_EOL;
```

### 🔵 XSS — `classes/hooks/class-hook-page-install.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/hooks/class-hook-page-install.php
+++ b/classes/hooks/class-hook-page-install.php
@@ -120 +120 @@
+			// FIX: esc_html( $steps[ $cur_step ] )   /* or esc_attr / wp_kses_post depending on context */
 			<h3><?php echo $steps[ $cur_step ]; ?></h3>
```

### 🔵 XSS — `classes/hooks/class-hook-page-install.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/hooks/class-hook-page-install.php
+++ b/classes/hooks/class-hook-page-install.php
@@ -125 +125 @@
+			// FIX: esc_html( $cur_step )   /* or esc_attr / wp_kses_post depending on context */
 			<div class='rp4wp-step rp4wp-step-<?php echo $cur_step; ?>' rel='<?php echo $cur_step; ?>'>
```

### 🔵 XSS — `classes/hooks/class-hook-page-install.php:139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/hooks/class-hook-page-install.php
+++ b/classes/hooks/class-hook-page-install.php
@@ -139 +139 @@
+					// FIX: esc_html( $installer_nonce )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<input type='hidden' id='rp4wp_nonce' value='" . $installer_nonce . "' />" . PHP_EOL;
```

---

```
======================================
Round Summary

Target:          related-posts-for-wp
Version:         2.3.0
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
