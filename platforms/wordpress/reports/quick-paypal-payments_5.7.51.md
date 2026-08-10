# Vulnerability Scan Report — `quick-paypal-payments` v5.7.51

- Generated: 2026-08-10 05:17:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25d6d8f68c33f43401148d1d149d38fcedd8e356a708727fb9d284a50a00e401`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 10 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 14 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `legacy/settings.php:286` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -286 +286 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_options' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:288` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -288 +288 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_send' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:290` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -290 +290 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_style' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:292` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -292 +292 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_coupon' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:294` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -294 +294 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_error' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:296` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -296 +296 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_address' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:1868` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1868 +1868 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_options' . $id );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:1869` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1869 +1869 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_send' . $id );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:1870` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1870 +1870 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_error' . $id );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:1871` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1871 +1871 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_style' . $id );
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -130 +130 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qpp_email', $qpp_email );
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -151 +151 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qpp_setup', $qpp_setup );
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:1114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1114 +1114 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qpp_mailinglist', $list );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:429` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -429 +429 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_options' . $id, $qpp );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:433` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -433 +433 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_options' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:784` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -784 +784 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_style' . $id, $styles );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:788` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -788 +788 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_style' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1099` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1099 +1099 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_send' . $id, $send );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1118 +1118 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_send' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1254 +1254 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_error' . $id, $error );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1258` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1258 +1258 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_error' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1417` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1417 +1417 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_autoresponder' . $id, $auto );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1425` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1425 +1425 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_autoresponder' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1552` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1552 +1552 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_address' . $id, $address );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1556` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1556 +1556 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_error' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1740` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1740 +1740 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_coupon' . $id, $coupon );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1751` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1751 +1751 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_coupon' . $id );
```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-paypal-payments.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qpp_validate_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qpp_validate_form_callback() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qpp_payment_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-paypal-payments.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qpp_process_express_checkout_payment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'qpp_process_express_checkout_payment' -> qpp_process_express_checkout_payment() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `legacy/quick-paypal-payments.php:1216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from UNSLASHED-REQUEST in qpp_display_form - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `legacy/ipn-verification.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/legacy/ipn-verification.php
+++ b/legacy/ipn-verification.php
@@ -32 +32 @@
+	// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 	return (string) apply_filters( 'qpp_raw_ipn_payload', file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          quick-paypal-payments
Version:         5.7.51
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      30  FalsePositives(x-verified): 1
Root Cause:      update_option( 'qpp_options' . $id, $update );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
