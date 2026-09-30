# Vulnerability Scan Report — `yaad-sarig-payment-gateway-for-wc` v2.2.13

- Generated: 2026-09-30 10:09:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9094a3b9c542dc1e7a5750d4af252629f9040e9d542d45393d1eeb79432f2a4d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `10bit-woocommerce-infra/apple-pay-ajax-actions.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/10bit-woocommerce-infra/apple-pay-ajax-actions.php
+++ b/10bit-woocommerce-infra/apple-pay-ajax-actions.php
@@ -20 +20 @@
+        // FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
         copy($source, $destination);
```

### 🔵 PATH_TRAVERSAL — `10bit-woocommerce-infra/apple-pay-ajax-actions.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/10bit-woocommerce-infra/apple-pay-ajax-actions.php
+++ b/10bit-woocommerce-infra/apple-pay-ajax-actions.php
@@ -25 +25 @@
+        // FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
         copy($source, $destination);
```

### 🔵 PATH_TRAVERSAL — `10bit-woocommerce-infra/apple-pay-ajax-actions.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/10bit-woocommerce-infra/apple-pay-ajax-actions.php
+++ b/10bit-woocommerce-infra/apple-pay-ajax-actions.php
@@ -29 +29 @@
+        // FIX: sanitize_file_name( basename( $destination ) ) + base-dir containment check
         unlink($destination);
```

### 🔵 FILE_DELETE — `10bit-woocommerce-infra/apple-pay-ajax-actions.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/10bit-woocommerce-infra/apple-pay-ajax-actions.php
+++ b/10bit-woocommerce-infra/apple-pay-ajax-actions.php
@@ -29 +29 @@
+        // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
         unlink($destination);
```

---

```
======================================
Round Summary

Target:          yaad-sarig-payment-gateway-for-wc
Version:         2.2.13
Finding:         path_traversal via copy
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      copy($source, $destination);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
