# Vulnerability Scan Report — `dashboard-welcome-for-elementor` v1.0.11

- Generated: 2026-08-10 11:03:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0df014384511713be217f361ac9f300a6288524b9fa1c310b3e37f23ff8d0f36`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `classes/class-dwel-admin.php:446` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-dwel-admin.php
+++ b/classes/class-dwel-admin.php
@@ -446 +446 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'dwe_hide_from_subsites', isset( $_POST['dwe_hide_from_subsites'] ) );
```

---

```
======================================
Round Summary

Target:          dashboard-welcome-for-elementor
Version:         1.0.11
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'dwe_hide_from_subsites', isset( $_POST['dwe_hide_from_subsites']
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
