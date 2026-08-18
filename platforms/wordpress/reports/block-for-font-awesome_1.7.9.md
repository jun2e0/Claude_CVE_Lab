# Vulnerability Scan Report — `block-for-font-awesome` v1.7.9

- Generated: 2026-08-18 05:24:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abcb0503949b649aecfcb2b2c0e96ce477ab32db4c991ab35b1840bab437e06e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 12 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -259 +259 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fa_source', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fa_source'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -261 +261 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fe', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fe'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -262 +262 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_be', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_be'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -264 +264 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fa7_fe', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fa7_fe'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:265` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -265 +265 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fa7_be', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fa7_be'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:267` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -267 +267 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fa6_fe', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fa6_fe'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -268 +268 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_fa6_be', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_fa6_be'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -270 +270 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_kit', sanitize_url( wp_unslash( $_POST['fa_enqueue_kit'] ?? '' ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:271` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -271 +271 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_kit_fe', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_kit_fe'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:272` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -272 +272 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_kit_be', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_kit_be'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:280` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -280 +280 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_local_fe', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_local_fe'] ?? 0 ) ) );
```

### 🔵 OPTIONS_WRITE — `block-for-font-awesome.php:281` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/block-for-font-awesome.php
+++ b/block-for-font-awesome.php
@@ -281 +281 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'fa_enqueue_local_be', (int) sanitize_text_field( wp_unslash( $_POST['fa_enqueue_local_be'] ?? 0 ) ) );
```

---

```
======================================
Round Summary

Target:          block-for-font-awesome
Version:         1.7.9
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      update_option( 'fa_enqueue_fa_source', (int) sanitize_text_field( wp_unslash( $_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
