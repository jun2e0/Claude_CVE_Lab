# Vulnerability Scan Report — `woo-image-seo` v1.5.0

- Generated: 2026-08-04 02:01:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `729c9b5e9443ee912ccc8dccac13840c5937b35c653a18311005a3a59664c8aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `lib/ajax-actions/save-settings.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/ajax-actions/save-settings.php
+++ b/lib/ajax-actions/save-settings.php
@@ -21 +21 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'woo_image_seo', json_encode( $_POST, JSON_NUMERIC_CHECK ) );
```

---

```
======================================
Round Summary

Target:          woo-image-seo
Version:         1.5.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'woo_image_seo', json_encode( $_POST, JSON_NUMERIC_CHECK ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
