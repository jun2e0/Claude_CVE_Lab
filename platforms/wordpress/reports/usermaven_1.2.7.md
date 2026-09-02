# Vulnerability Scan Report — `usermaven` v1.2.7

- Generated: 2026-09-02 23:51:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db3ec9d712408523a3013a97570fec208e0acaf231b82e29cf4d002e5513681b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 12 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -66 +66 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'usermaven_autocapture', $autocapture );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -67 +67 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'usermaven_form_tracking', $form_tracking );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -68 +68 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'usermaven_cookie_less_tracking', $cookie_less_tracking );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -69 +69 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'usermaven_identify_verification', $identify_verification );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -70 +70 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'usermaven_embed_dashboard', $embed_dashboard );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:82` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -82 +82 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_track_woocommerce', $track_woocommerce );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -86 +86 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_administrator', isset( $_POST['role_administrator'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -87 +87 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_author', isset( $_POST['role_author'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -88 +88 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_contributor', isset( $_POST['role_contributor'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -89 +89 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_editor', isset( $_POST['role_editor'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -90 +90 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_subscriber', isset( $_POST['role_subscriber'] ) ? true : false );
```

### 🔵 OPTIONS_WRITE — `includes/usermaven-settings-form.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/usermaven-settings-form.php
+++ b/includes/usermaven-settings-form.php
@@ -91 +91 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option( 'usermaven_role_translator', isset( $_POST['role_translator'] ) ? true : false );
```

---

```
======================================
Round Summary

Target:          usermaven
Version:         1.2.7
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      update_option( 'usermaven_autocapture', $autocapture );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
