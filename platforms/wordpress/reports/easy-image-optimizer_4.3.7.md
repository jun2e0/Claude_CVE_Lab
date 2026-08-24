# Vulnerability Scan Report — `easy-image-optimizer` v4.3.7

- Generated: 2026-08-24 10:57:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f4230ddeb8bca346bc4578f7bbead8b7d7067688a0a3269622e16575e377d3d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 14 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1050` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1050 +1050 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_debug', $easyio_debug );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1052` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1052 +1052 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_metadata_remove', $easyio_metadata_remove );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1054` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1054 +1054 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'exactdn_all_the_things', $exactdn_all_the_things );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1056` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1056 +1056 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'exactdn_lossy', $exactdn_lossy );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1058` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1058 +1058 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'exactdn_hidpi', $exactdn_hidpi );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1062` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1062 +1062 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_add_missing_dims', $easyio_add_missing_dims );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1064` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1064 +1064 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_lazy_load', $easyio_lazy_load );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1066` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1066 +1066 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_ll_autoscale', $easyio_ll_autoscale );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1070` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1070 +1070 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_use_lqip', $easyio_use_lqip );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1072` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1072 +1072 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_use_dcip', $easyio_use_dcip );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1076` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1076 +1076 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_ll_external_bg', $easyio_ll_external_bg );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1080` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1080 +1080 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_allow_multisite_override', $easyio_allow_multisite_override );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1082` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1082 +1082 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_enable_help', $easyio_enable_help );
```

### 🔵 OPTIONS_WRITE — `classes/class-settings.php:1087` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-settings.php
+++ b/classes/class-settings.php
@@ -1087 +1087 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_site_option( 'easyio_allow_multisite_override', $easyio_allow_multisite_override );
```

---

```
======================================
Round Summary

Target:          easy-image-optimizer
Version:         4.3.7
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      14  FalsePositives(x-verified): 0
Root Cause:      \update_site_option( 'easyio_debug', $easyio_debug );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
