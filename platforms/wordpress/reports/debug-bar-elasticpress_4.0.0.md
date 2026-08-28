# Vulnerability Scan Report — `debug-bar-elasticpress` v4.0.0

- Generated: 2026-08-28 00:29:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83dfe6a16070effd0ad089fd5748b0d1be84d83fa24cb4ccda83e1cb9ed350ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `classes/QueryLog.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/QueryLog.php
+++ b/classes/QueryLog.php
@@ -64 +64 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_site_option( 'ep_enable_logging', $this->sanitize_enable_logging( $_POST['ep_enable_logging'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
```

### 🔵 OPTIONS_WRITE — `classes/QueryLog.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/QueryLog.php
+++ b/classes/QueryLog.php
@@ -66 +66 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option( 'ep_query_log_by_status', sanitize_text_field( wp_unslash( $_POST['ep_query_log_by_status'] ) ) );
```

---

```
======================================
Round Summary

Target:          debug-bar-elasticpress
Version:         4.0.0
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_site_option( 'ep_enable_logging', $this->sanitize_enable_logging( $_POST[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
