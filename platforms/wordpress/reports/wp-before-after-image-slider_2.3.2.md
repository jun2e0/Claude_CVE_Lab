# Vulnerability Scan Report — `wp-before-after-image-slider` v2.3.2

- Generated: 2026-08-03 10:09:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `adf6d43e6bef8634fa2a83c316ec83212005a48f78361621919eff0068096490`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/admin/LazyLoadSettings.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/LazyLoadSettings.php
+++ b/includes/admin/LazyLoadSettings.php
@@ -555 +555 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'coca_bais_lazy_load_enabled', ! empty( $_POST['coca_bais_lazy_load_enabled'] ) ? 1 : 0 );
```

---

```
======================================
Round Summary

Target:          wp-before-after-image-slider
Version:         2.3.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'coca_bais_lazy_load_enabled', ! empty( $_POST['coca_bais_lazy_lo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
