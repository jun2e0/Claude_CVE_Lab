# Vulnerability Scan Report — `woo-auto-coupons` v3.0.49

- Generated: 2026-08-04 05:24:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `511905cd1b3c5353d937c738f73b7ddb8f601597f2e8173e6474633b04a549f8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 11 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wac_functions.php:406` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -406 +406 @@
+                  // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                   Host <?php echo (isset($_SERVER['HTTP_HOST'])?$_SERVER['HTTP_HOST']:'').'@'.(isset($_SERVER['SERVER_ADDR'])?$_SERVER['SERVER_ADDR']:''); ?><br>
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:123` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -123 +123 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_POST['bulk_apply_future'])) $bulk_apply_future=sanitize_text_field($_POST['bulk_apply_future']); update_option('wac_bulk_apply_future',$bulk_apply_future);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -125 +125 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_POST['bulk_url_future'])) $bulk_url_future=sanitize_text_field($_POST['bulk_url_future']); update_option('wac_bulk_url_future',$bulk_url_future);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -129 +129 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $coupon_email=intval($_POST['coupon_email']); update_option('wac_coupon_email',$coupon_email);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -130 +130 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $email_prompt=sanitize_text_field($_POST['email_prompt']); update_option('wac_email_prompt',$email_prompt);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -131 +131 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $email_err=sanitize_text_field($_POST['email_err']); update_option('wac_email_err',$email_err);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:132` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -132 +132 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $email_dismiss=sanitize_text_field($_POST['email_dismiss']); update_option('wac_email_dismiss',$email_dismiss);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:133` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -133 +133 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $min_qty_ntf=sanitize_text_field($_POST['min_qty_ntf']); update_option('wac_min_qty_ntf',$min_qty_ntf);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -134 +134 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $max_qty_ntf=sanitize_text_field($_POST['max_qty_ntf']); update_option('wac_max_qty_ntf',$max_qty_ntf);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -135 +135 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $uninstall=sanitize_text_field($_POST['wac_uninstall']); update_option('wac_uninstall',$uninstall);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -136 +136 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       $sc_cart=sanitize_text_field($_POST['sc_cart']); update_option('wac_sc_cart',$sc_cart);
```

### 🔵 OPTIONS_WRITE — `wac_functions.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -162 +162 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       if(isset($_GET['wac_dismiss_upgrade'])) update_option('wac_dismiss_upgrade',$wac_version,'no');
```

## Cross-verified false positives

### ⚫ XSS — `wac_functions.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wac_functions.php
+++ b/wac_functions.php
@@ -487 +487 @@
+        // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         wac_tab('<?php if(isset($_REQUEST['tab'])) echo sanitize_text_field($_REQUEST['tab']); else echo 'status';?>');
```

---

```
======================================
Round Summary

Target:          woo-auto-coupons
Version:         3.0.49
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      Host <?php echo (isset($_SERVER['HTTP_HOST'])?$_SERVER['HTTP_HOST']:'').'@'.(iss
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
