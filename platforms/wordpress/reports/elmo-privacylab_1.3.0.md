# Vulnerability Scan Report — `elmo-privacylab` v1.3.0

- Generated: 2026-12-10 01:13:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5186d824711ab328eea7a2827ffbdbd3f8bf607b288151d1d2437aad2ae06218`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/class-elmo-plugin-admin.php:215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-elmo-plugin-admin.php
+++ b/includes/class-elmo-plugin-admin.php
@@ -215 +215 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'elmo_code_v2', sanitize_text_field( wp_unslash( $_POST['elmo_code_v2'] ) ) );
```

### 🔵 OPTIONS_WRITE — `includes/class-elmo-plugin-admin.php:216` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-elmo-plugin-admin.php
+++ b/includes/class-elmo-plugin-admin.php
@@ -216 +216 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'elmo_language', sanitize_text_field( wp_unslash( $_POST['elmo_language'] ) ) );
```

---

```
======================================
Round Summary

Target:          elmo-privacylab
Version:         1.3.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'elmo_code_v2', sanitize_text_field( wp_unslash( $_POST['elmo_cod
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
