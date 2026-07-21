# Vulnerability Scan Report — `wordpress-seo` v28.0

- Generated: 2026-07-17 02:09:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `348ac1e90fc5a1e50b716757728e2d6300918b3c8a0795d84e264f23cbf3776f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/pages/tools.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/pages/tools.php
+++ b/admin/pages/tools.php
@@ -86 +86 @@
+// FIX: use an allowlist; validate_file($tool_page) and restrict to a known base dir
 require_once WPSEO_PATH . 'admin/views/tool-' . $tool_page . '.php';
```

### 🔵 PATH_TRAVERSAL — `admin/views/tool-file-editor.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/tool-file-editor.php
+++ b/admin/views/tool-file-editor.php
@@ -88 +88 @@
+			// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 			fwrite( $f, $ht_access_new );
```

---

```
======================================
Round Summary

Target:          wordpress-seo
Version:         28.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      require_once WPSEO_PATH . 'admin/views/tool-' . $tool_page . '.php';
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
