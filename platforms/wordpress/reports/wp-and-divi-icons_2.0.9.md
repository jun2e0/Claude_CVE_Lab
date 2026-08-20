# Vulnerability Scan Report — `wp-and-divi-icons` v2.0.9

- Generated: 2026-08-20 01:49:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f78147f790b3d4a6bb3534ec128c08e5cb37ae37eb8d0432e97fefe4dcdf4da`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/admin.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -96 +96 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('agsdi-legacy-sets-loading', empty($_POST['agsdi-legacy-sets-loading']) ? 0 : 1);
```

---

```
======================================
Round Summary

Target:          wp-and-divi-icons
Version:         2.0.9
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('agsdi-legacy-sets-loading', empty($_POST['agsdi-legacy-sets-loadi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
