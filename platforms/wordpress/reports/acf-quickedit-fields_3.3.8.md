# Vulnerability Scan Report — `acf-quickedit-fields` v3.3.8

- Generated: 2026-07-24 08:26:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d958618ff5cb7259a0f96730f9caff584bf6fda05f7493df733aeadb0cddbada`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 RCE — `include/ACFQuickEdit/Ajax/AjaxHandler.php:168` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/ACFQuickEdit/Ajax/AjaxHandler.php
+++ b/include/ACFQuickEdit/Ajax/AjaxHandler.php
@@ -168 +168 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 				$params = call_user_func( $this->sanitize_callback, $params );
```

### 🔵 RCE — `include/ACFQuickEdit/Ajax/AjaxHandler.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/ACFQuickEdit/Ajax/AjaxHandler.php
+++ b/include/ACFQuickEdit/Ajax/AjaxHandler.php
@@ -173 +173 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 			if ( $result = call_user_func( $this->callback, $params ) ) {
```

---

```
======================================
Round Summary

Target:          acf-quickedit-fields
Version:         3.3.8
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $params = call_user_func( $this->sanitize_callback, $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
