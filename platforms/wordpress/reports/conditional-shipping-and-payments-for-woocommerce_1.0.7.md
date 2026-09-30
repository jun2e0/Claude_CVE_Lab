# Vulnerability Scan Report — `conditional-shipping-and-payments-for-woocommerce` v1.0.7

- Generated: 2026-09-30 23:04:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `186b269f9643c87a2c6a6417b00208360df78af349026374195525d17cda20e9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc/class-admin.php:59` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -59 +59 @@
+				// FIX: use an allowlist; validate_file($search_args['include']) and restrict to a known base dir
 				$search_args['include'] = array_map('absint', $_POST['ids']);
```

### 🔵 LFI — `inc/class-admin.php:75` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -75 +75 @@
+				// FIX: use an allowlist; validate_file($search_args['include']) and restrict to a known base dir
 				$search_args['include'] = array_map('absint', $_POST['ids']);
```

---

```
======================================
Round Summary

Target:          conditional-shipping-and-payments-for-woocommerce
Version:         1.0.7
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $search_args['include'] = array_map('absint', $_POST['ids']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
