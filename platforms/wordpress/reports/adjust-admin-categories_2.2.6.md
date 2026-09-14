# Vulnerability Scan Report — `adjust-admin-categories` v2.2.6

- Generated: 2026-09-13 23:35:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c62f22725620be51449d96efd172944aa2c9a7b99da22f42f7eeffecbfc8bce8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `admin/admin.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -17 +17 @@
+    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
     extract( $_POST );
```

---

```
======================================
Round Summary

Target:          adjust-admin-categories
Version:         2.2.6
Finding:         rce via extract
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      extract( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
