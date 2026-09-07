# Vulnerability Scan Report — `quick-paypal-payments` v6.0.2

- Generated: 2026-09-07 06:14:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `58ca544d7619b57727e3d7f33a07af5099bd8c84efc5e3c85a9ba85508845458`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 15 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 31 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `legacy/settings.php:787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -787 +787 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_options' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:789` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -789 +789 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_send' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:791` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -791 +791 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_style' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:793` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -793 +793 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_coupon' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:795` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -795 +795 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_error' . $id, $update );
```

### 🟠 OPTIONS_WRITE — `legacy/settings.php:797` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -797 +797 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'qpp_address' . $id, $update );
```

### 🟢 OPTIONS_WRITE — `legacy/messages.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/messages.php
+++ b/legacy/messages.php
@@ -136 +136 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qpp_messages' . $id, $result['messages'], false );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:956` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -956 +956 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_options' . $id, $qpp );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:960` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -960 +960 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_options' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1303` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1303 +1303 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_style' . $id, $styles );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1307` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1307 +1307 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_style' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1692` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1692 +1692 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_send' . $id, $send );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1696` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1696 +1696 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_send' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1822` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1822 +1822 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_error' . $id, $error );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1826` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1826 +1826 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_error' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:1919` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1919 +1919 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_send' . $id, $send );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2205 +2205 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_autoresponder' . $id, $auto );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2214 +2214 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_autoresponder' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2376 +2376 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_address' . $id, $address );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2382` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2382 +2382 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_address' . $id );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2573` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2573 +2573 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qpp_coupon' . $id, $coupon );
```

### 🔵 OPTIONS_WRITE — `legacy/settings.php:2584` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2584 +2584 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option( 'qpp_coupon' . $id );
```

### ⚪ OPTIONS_WRITE — `legacy/settings.php:2711` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2711 +2711 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_options' . $id );
```

### ⚪ OPTIONS_WRITE — `legacy/settings.php:2712` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2712 +2712 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_send' . $id );
```

### ⚪ OPTIONS_WRITE — `legacy/settings.php:2713` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2713 +2713 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_error' . $id );
```

### ⚪ OPTIONS_WRITE — `legacy/settings.php:2714` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -2714 +2714 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option( 'qpp_style' . $id );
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

### 🔶 AUTH_BYPASS — `legacy/quick-paypal-payments.php:1380` (medium confidence)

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
Version:         6.0.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 1
Root Cause:      update_option( 'qpp_options' . $id, $update );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
