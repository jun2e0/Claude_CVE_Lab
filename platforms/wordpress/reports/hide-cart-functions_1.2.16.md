# Vulnerability Scan Report — `hide-cart-functions` v1.2.16

- Generated: 2026-12-09 10:43:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d2dba22ca16f69b8390f70c1c4575e90786e818c7e4df4177f351736bfe911f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/hwcf-admin.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-admin.php
+++ b/admin/hwcf-admin.php
@@ -130 +130 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option("hwcf_delete_on_deactivation", isset($_POST["settings_action"]) ? (int)$_POST["settings_action"] : 0);
```

### 🔵 OPTIONS_WRITE — `admin/hwcf-admin.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-admin.php
+++ b/admin/hwcf-admin.php
@@ -146 +146 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option("hwcf_cripple_bots", isset($_POST["settings_action"]) ? (int)$_POST["settings_action"] : 0);
```

### 🔵 OPTIONS_WRITE — `admin/hwcf-admin.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-admin.php
+++ b/admin/hwcf-admin.php
@@ -162 +162 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option("hwcf_disable_purchases", isset($_POST["settings_action"]) ? (int)$_POST["settings_action"] : 0);
```

## Cross-verified false positives

### ⚫ XSS — `admin/hwcf-table.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-table.php
+++ b/admin/hwcf-table.php
@@ -122 +122 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_key($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `admin/hwcf-table.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-table.php
+++ b/admin/hwcf-table.php
@@ -125 +125 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_key($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `admin/hwcf-table.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/hwcf-table.php
+++ b/admin/hwcf-table.php
@@ -128 +128 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_key($_REQUEST['page'])) . '" />';
```

---

```
======================================
Round Summary

Target:          hide-cart-functions
Version:         1.2.16
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      update_option("hwcf_delete_on_deactivation", isset($_POST["settings_action"]) ? 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
