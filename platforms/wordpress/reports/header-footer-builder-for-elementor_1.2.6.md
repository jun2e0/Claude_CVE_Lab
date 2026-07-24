# Vulnerability Scan Report — `header-footer-builder-for-elementor` v1.2.6

- Generated: 2026-07-24 03:19:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `daef8355e6390bdd00110be77017950292c0958166d432375af17a471d669623`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `header-footer-template/header-footer-menu/header-footer-menu.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/header-footer-template/header-footer-menu/header-footer-menu.php
+++ b/header-footer-template/header-footer-menu/header-footer-menu.php
@@ -137 +137 @@
+    // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
     $include  = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp_unslash( $_POST['include_pages'] ) )   : [];
```

### 🔵 LFI — `header-footer-template/header-footer-menu/header-footer-menu.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/header-footer-template/header-footer-menu/header-footer-menu.php
+++ b/header-footer-template/header-footer-menu/header-footer-menu.php
@@ -176 +176 @@
+    // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
     $include = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp_unslash( $_POST['include_pages'] ) )   : [];
```

---

```
======================================
Round Summary

Target:          header-footer-builder-for-elementor
Version:         1.2.6
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $include  = isset( $_POST['include_pages'] )   ? array_map( 'intval', (array) wp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
