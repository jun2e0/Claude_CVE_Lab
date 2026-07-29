# Vulnerability Scan Report — `widget-css-classes` v1.5.4.1

- Generated: 2026-07-29 09:51:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf5e588f0d155a0147aa7ec1fc65552af75287d9009816a62d6e884cb148c2e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/widget-css-classes-settings.class.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/widget-css-classes-settings.class.php
+++ b/includes/widget-css-classes-settings.class.php
@@ -282 +282 @@
+					// FIX: use an allowlist; validate_file($_FILES['widget-css-classes-settings-import-file']) and restrict to a known base dir
 					file_get_contents( $_FILES['widget-css-classes-settings-import-file']['tmp_name'] )
```

---

```
======================================
Round Summary

Target:          widget-css-classes
Version:         1.5.4.1
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      file_get_contents( $_FILES['widget-css-classes-settings-import-file']['tmp_name'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
