# Vulnerability Scan Report — `colissimo-shipping-methods-for-woocommerce` v2.10.0

- Generated: 2026-07-26 03:01:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `072e2028570d43acd11421c50f30f9e2993322f42afe34226028b5922f94ff2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/init.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/init.php
+++ b/admin/init.php
@@ -145 +145 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo LpcHelper::renderPartial('orders' . DS . 'lpc_orders_list_table.php', $args);
```

### 🟢 XSS — `admin/init.php:149` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/init.php
+++ b/admin/init.php
@@ -149 +149 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo LpcHelper::renderPartial('orders' . DS . 'lpc_orders_slip_creation.php', $args);
```

### 🔵 FILE_UPLOAD — `admin/labels/import/lpc_label_outward_import_action.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/labels/import/lpc_label_outward_import_action.php
+++ b/admin/labels/import/lpc_label_outward_import_action.php
@@ -61 +61 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($file, $uploadOverrides);
```

### 🔵 LFI — `admin/labels/import/lpc_label_outward_import_action.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/labels/import/lpc_label_outward_import_action.php
+++ b/admin/labels/import/lpc_label_outward_import_action.php
@@ -73 +73 @@
+            // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
             $fileContent = file_get_contents($file['file']);
```

### 🔵 FILE_UPLOAD — `admin/shipping/lpc_shipping_rates.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/shipping/lpc_shipping_rates.php
+++ b/admin/shipping/lpc_shipping_rates.php
@@ -136 +136 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($file, $uploadOverrides);
```

### 🔵 LFI — `admin/shipping/lpc_shipping_rates.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/shipping/lpc_shipping_rates.php
+++ b/admin/shipping/lpc_shipping_rates.php
@@ -148 +148 @@
+            // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
             $fileContent = file_get_contents($file['file']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/init.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lpc_feedback_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismissFeedback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/orders/lpc_orders_list_table.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_list_table.php
+++ b/admin/partials/orders/lpc_orders_list_table.php
@@ -19 +19 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

### ⚫ XSS — `admin/partials/orders/lpc_orders_list_table.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_list_table.php
+++ b/admin/partials/orders/lpc_orders_list_table.php
@@ -29 +29 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

### ⚫ XSS — `admin/partials/orders/lpc_orders_slip_creation.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_slip_creation.php
+++ b/admin/partials/orders/lpc_orders_slip_creation.php
@@ -21 +21 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

### ⚫ XSS — `admin/partials/orders/lpc_orders_slip_creation.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_slip_creation.php
+++ b/admin/partials/orders/lpc_orders_slip_creation.php
@@ -30 +30 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

### ⚫ XSS — `admin/partials/orders/lpc_orders_slip_history.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_slip_history.php
+++ b/admin/partials/orders/lpc_orders_slip_history.php
@@ -18 +18 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

### ⚫ XSS — `admin/partials/orders/lpc_orders_slip_history.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/orders/lpc_orders_slip_history.php
+++ b/admin/partials/orders/lpc_orders_slip_history.php
@@ -27 +27 @@
+				   // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				   value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['page']))); ?>" />
```

---

```
======================================
Round Summary

Target:          colissimo-shipping-methods-for-woocommerce
Version:         2.10.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      echo LpcHelper::renderPartial('orders' . DS . 'lpc_orders_list_table.php', $args
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
