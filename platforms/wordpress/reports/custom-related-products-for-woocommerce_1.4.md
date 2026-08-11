# Vulnerability Scan Report — `custom-related-products-for-woocommerce` v1.4

- Generated: 2026-08-11 08:32:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c29d1c379909e4aed47cb0516b85fbf799bb15aefdc85110fc2411bb9d8da14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `woocommerce-custom-related-products.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce-custom-related-products.php
+++ b/woocommerce-custom-related-products.php
@@ -188 +188 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'crp_empty_behavior', $_POST['crp_empty_behavior'] );
```

---

```
======================================
Round Summary

Target:          custom-related-products-for-woocommerce
Version:         1.4
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'crp_empty_behavior', $_POST['crp_empty_behavior'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
