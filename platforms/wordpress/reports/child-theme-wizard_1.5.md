# Vulnerability Scan Report — `child-theme-wizard` v1.5

- Generated: 2026-07-23 10:46:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7efb114884705fdfb0c1788d93676189014409c9b116f69d48c0c1a1f04e4c3d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `child-theme-wizard.php:81` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/child-theme-wizard.php
+++ b/child-theme-wizard.php
@@ -81 +81 @@
+			// FIX: use an allowlist; validate_file($_POST['include-gpl']) and restrict to a known base dir
 			'include-gpl' => ( isset( $_POST['include-gpl'] ) && $_POST['include-gpl'] === 'on' ) ? 'on' : 'off',
```

---

```
======================================
Round Summary

Target:          child-theme-wizard
Version:         1.5
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      'include-gpl' => ( isset( $_POST['include-gpl'] ) && $_POST['include-gpl'] === '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
