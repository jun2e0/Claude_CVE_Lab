# Vulnerability Scan Report — `ry-woocommerce-tools` v2026.7.19

- Generated: 2026-07-25 05:51:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2c6dd0e382f7083d20377ec1f2026fd7c5ab4de60909a6440c732cb38325563`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `woocommerce/shipping/ecpay/includes/admin.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce/shipping/ecpay/includes/admin.php
+++ b/woocommerce/shipping/ecpay/includes/admin.php
@@ -93 +93 @@
+        // FIX: esc_html( $_GET['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!wp_verify_nonce(($_GET['_wpnonce'] ?? ''), 'ry-print-shipping')) {
```

### 🔵 XSS — `woocommerce/shipping/smilepay/includes/admin.php:59` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce/shipping/smilepay/includes/admin.php
+++ b/woocommerce/shipping/smilepay/includes/admin.php
@@ -59 +59 @@
+        // FIX: esc_html( $_GET['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!wp_verify_nonce(($_GET['_wpnonce'] ?? ''), 'ry-print-shipping')) {
```

---

```
======================================
Round Summary

Target:          ry-woocommerce-tools
Version:         2026.7.19
Finding:         xss via print
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if (!wp_verify_nonce(($_GET['_wpnonce'] ?? ''), 'ry-print-shipping')) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
