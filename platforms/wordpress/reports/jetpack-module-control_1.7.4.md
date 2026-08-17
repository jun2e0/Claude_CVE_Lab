# Vulnerability Scan Report — `jetpack-module-control` v1.7.4

- Generated: 2026-08-17 10:29:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fade4ac4acfbf146ac579916995a02737edf50d3625b5ebfd38e368d5a637873`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/class-network.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-network.php
+++ b/inc/class-network.php
@@ -44 +44 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_site_option( 'jetpack_mc_manual_control', isset( $_POST['jetpack_mc_manual_control'] ) );
```

### 🔵 OPTIONS_WRITE — `inc/class-network.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-network.php
+++ b/inc/class-network.php
@@ -45 +45 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_site_option( 'jetpack_mc_development_mode', isset( $_POST['jetpack_mc_development_mode'] ) );
```

### 🔵 OPTIONS_WRITE — `inc/class-network.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-network.php
+++ b/inc/class-network.php
@@ -47 +47 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_site_option( 'jetpack_mc_subsite_override', isset( $_POST['jetpack_mc_subsite_override'] ) );
```

---

```
======================================
Round Summary

Target:          jetpack-module-control
Version:         1.7.4
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      \update_site_option( 'jetpack_mc_manual_control', isset( $_POST['jetpack_mc_manu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
