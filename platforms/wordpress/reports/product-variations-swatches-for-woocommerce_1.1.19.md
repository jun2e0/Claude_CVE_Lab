# Vulnerability Scan Report — `product-variations-swatches-for-woocommerce` v1.1.19

- Generated: 2026-08-28 13:31:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28dae8a050b7188a71e38ef0ecdbcb8408f3cc8119230e63d42da7127ed5d450`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/admin/settings.php:1233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings.php
+++ b/includes/admin/settings.php
@@ -1233 +1233 @@
+			// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 			$file_content = file_get_contents( $import['tmp_name'] );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          product-variations-swatches-for-woocommerce
Version:         1.1.19
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $file_content = file_get_contents( $import['tmp_name'] );// phpcs:ignore WordPre
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
