# Vulnerability Scan Report — `my-wp-brand` v1.1.4

- Generated: 2026-08-04 02:04:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a8113cf4957b96eaeab53e7be1b0ae9a8f671d19a81bd5b7350e777134f71179`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 12 |

## Findings (candidates / confirmed)

### 🟢 XSS — `mwb.php:470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -470 +470 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" id="wp-version-hide" <?php echo empty( get_option( 'wp-version-hide' ) ) ? 'checked' : ''; ?> <?php echo get_option( 'wp-version-hide' ) === 'on' ? 'checked' : '' ;?> />
```

### 🔵 OPTIONS_WRITE — `mwb.php:566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -566 +566 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 add_option( 'hide-plugins' , array_map( 'sanitize_text_field', $_POST['plugins'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:569` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -569 +569 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'hide-plugins' , array_map( 'sanitize_text_field', $_POST['plugins'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:602` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -602 +602 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option( 'admin-bar-logo' , esc_url_raw( $_POST['hidden_admin_bar_logo'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:604` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -604 +604 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'admin-bar-logo' , esc_url_raw( $_POST['hidden_admin_bar_logo'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:613` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -613 +613 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option( 'login-logo' , esc_url_raw( $_POST['hidden_login_logo'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:615` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -615 +615 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'login-logo' , esc_url_raw( $_POST['hidden_login_logo'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:646` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -646 +646 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option( 'wp-version-hide' , sanitize_text_field( $_POST['wp_version_hide'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:648` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -648 +648 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'wp-version-hide' , sanitize_text_field( $_POST['wp_version_hide'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:663` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -663 +663 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option( 'wp-admin-footer-text' , sanitize_text_field( $_POST['wp_admin_footer_text'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:665` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -665 +665 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'wp-admin-footer-text' , sanitize_text_field( $_POST['wp_admin_footer_text'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:680` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches add_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -680 +680 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     add_option( 'wp-admin-bar-howdy-text' , sanitize_text_field( $_POST['wp_admin_bar_howdy_text'] ) );
```

### 🔵 OPTIONS_WRITE — `mwb.php:682` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mwb.php
+++ b/mwb.php
@@ -682 +682 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'wp-admin-bar-howdy-text' , sanitize_text_field( $_POST['wp_admin_bar_howdy_text'] ) );
```

---

```
======================================
Round Summary

Target:          my-wp-brand
Version:         1.1.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      <input type="checkbox" id="wp-version-hide" <?php echo empty( get_option( 'wp-ve
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
