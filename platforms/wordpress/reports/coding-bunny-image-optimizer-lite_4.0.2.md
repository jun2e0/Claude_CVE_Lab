# Vulnerability Scan Report — `coding-bunny-image-optimizer-lite` v4.0.2

- Generated: 2026-10-01 22:42:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a6a3ae2b7214bb35f846e63e82adbee46be00ef83ff780881d2455914e7ba87d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 11 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -42 +42 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_enable_conversion', $enable_conversion );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -45 +45 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_remove_metadata', $remove_metadata_in );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -46 +46 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_delete_original', $delete_original );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -57 +57 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_enable_resize', $enable_resize );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -58 +58 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_disable_big_image_threshold', $disable_big_image_threshold );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -65 +65 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_show_bulk_options', $show_bulk_options_in );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -67 +67 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('cbio_force_reoptimize', $force_reoptimize);
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:72` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -72 +72 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_enable_auto_alt_text', $enable_auto_alt_text_in );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -73 +73 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_force_overwrite_alt_text', $force_overwrite_alt_text_in );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -87 +87 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_enable_lazyload', $enable_lazyload );
```

### 🔵 OPTIONS_WRITE — `admin/image-optimizer.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/image-optimizer.php
+++ b/admin/image-optimizer.php
@@ -88 +88 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cbio_enable_lcp_preload', $enable_lcp_preload );
```

---

```
======================================
Round Summary

Target:          coding-bunny-image-optimizer-lite
Version:         4.0.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      update_option( 'cbio_enable_conversion', $enable_conversion );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
