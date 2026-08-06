# Vulnerability Scan Report — `my-wp-login-logo` v2.5.2

- Generated: 2026-08-06 05:10:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bb430416a9df7e4ba7c930f461c622ef2c3b0a5d779522dbd1c73291427d94cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `views/dashboard.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/dashboard.php
+++ b/views/dashboard.php
@@ -39 +39 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wp_custom_login_logo_fadein', $wp_custom_login_logo_fadein);
```

---

```
======================================
Round Summary

Target:          my-wp-login-logo
Version:         2.5.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('wp_custom_login_logo_fadein', $wp_custom_login_logo_fadein);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
