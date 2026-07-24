# Vulnerability Scan Report — `wp-user-frontend` v4.3.9

- Generated: 2026-07-24 07:22:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bde43d579438b5316efb08c90173bf79e1254d4b5d32948c2a079eb306ee3d0b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `includes/Admin/Forms/Admin_Form_Handler.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Forms/Admin_Form_Handler.php
+++ b/includes/Admin/Forms/Admin_Form_Handler.php
@@ -183 +183 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
         wp_redirect( $redirect );
```

### 🔵 OPEN_REDIRECT — `includes/Admin/Forms/Admin_Form_Handler.php:318` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Forms/Admin_Form_Handler.php
+++ b/includes/Admin/Forms/Admin_Form_Handler.php
@@ -318 +318 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
             wp_redirect( $redirect );
```

### ⚪ XSS — `includes/Setup_Wizard.php:341` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Setup_Wizard.php
+++ b/includes/Setup_Wizard.php
@@ -341 +341 @@
+                        // FIX: esc_html( $enable_payment )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="enable_payment" id="enable_payment" class="input-checkbox" value="1" <?php echo ( $enable_payment == 'on' ) ? 'checked="checked"' : ''; ?>/>
```

### ⚪ XSS — `includes/Setup_Wizard.php:348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Setup_Wizard.php
+++ b/includes/Setup_Wizard.php
@@ -348 +348 @@
+                        // FIX: esc_html( $install_wpuf_pages )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="install_wpuf_pages" id="install_wpuf_pages" class="input-checkbox" value="1" <?php echo ( $install_wpuf_pages == 'on' ) ? 'checked="checked"' : ''; ?>/>
```

## Cross-verified false positives

### ⚫ LFI — `Lib/Gateway/Paypal.php:501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Lib/Gateway/Paypal.php
+++ b/Lib/Gateway/Paypal.php
@@ -501 +501 @@
+            // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
             $raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `Lib/Gateway/Paypal.php:2531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Lib/Gateway/Paypal.php
+++ b/Lib/Gateway/Paypal.php
@@ -2531 +2531 @@
+			// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 			$raw_input = file_get_contents( 'php://input' );
```

### ⚫ XSS — `admin/form-builder/views/form-builder.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-builder/views/form-builder.php
+++ b/admin/form-builder/views/form-builder.php
@@ -59 +59 @@
+                            // FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
                             <li class="button ui-draggable ui-draggable-handle"><a class="<?php echo ( (int) $form->ID === $_GET['id'] ) ? 'active' : ''; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=wpuf-' . $form_type . '-forms&action=edit&id=' . $form->ID ) ); ?>"><?php echo esc_html( $form->post_title ); ?></a></li>
```

---

```
======================================
Round Summary

Target:          wp-user-frontend
Version:         4.3.9
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      wp_redirect( $redirect );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
