# Vulnerability Scan Report — `super-preloader-for-cloudflare` v1.3.1

- Generated: 2026-09-17 13:27:44Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e356952a48db77eedd4a151ec937bba5b8f03cb68c896a89c33ea44c2e2deb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/class-wpff-sp-post-handlers.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpff-sp-post-handlers.php
+++ b/includes/class-wpff-sp-post-handlers.php
@@ -94 +94 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'wpff_sp_batch_size', absint( $_POST['batch_size'] ) );
```

### 🔵 OPTIONS_WRITE — `includes/class-wpff-sp-post-handlers.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpff-sp-post-handlers.php
+++ b/includes/class-wpff-sp-post-handlers.php
@@ -98 +98 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'wpff_sp_delay_between_urls', absint( $_POST['delay_between_urls'] ) );
```

---

```
======================================
Round Summary

Target:          super-preloader-for-cloudflare
Version:         1.3.1
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'wpff_sp_batch_size', absint( $_POST['batch_size'] ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
