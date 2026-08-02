# Vulnerability Scan Report — `wp-last-modified-info` v1.9.6

- Generated: 2026-08-02 12:30:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b10916436147c7e21a4bdd506af8c10591a0526e16cb623d6387f61a40c216e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/Core/Backend/DashboardWidget.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Core/Backend/DashboardWidget.php
+++ b/inc/Core/Backend/DashboardWidget.php
@@ -134 +134 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'lmt_dashboard_widget_options', array_map( 'intval', $_POST['wplmi_widget_options'] ), false );
```

---

```
======================================
Round Summary

Target:          wp-last-modified-info
Version:         1.9.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'lmt_dashboard_widget_options', array_map( 'intval', $_POST['wplm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
