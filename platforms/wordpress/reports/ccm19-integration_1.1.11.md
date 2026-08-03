# Vulnerability Scan Report — `ccm19-integration` v1.1.11

- Generated: 2026-08-03 10:08:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7333e658ee653947e0591fdcb2debf1414f88fe14d40257f3b1463ce09e05f07`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `class-ccm19-integration.php:287` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-ccm19-integration.php
+++ b/class-ccm19-integration.php
@@ -287 +287 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option($option,stripslashes_deep($_POST[$option]));
```

---

```
======================================
Round Summary

Target:          ccm19-integration
Version:         1.1.11
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_site_option($option,stripslashes_deep($_POST[$option]));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
