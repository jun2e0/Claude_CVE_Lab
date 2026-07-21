# Vulnerability Scan Report — `classic-editor` v1.7.0

- Generated: 2026-07-17 02:10:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cc7799b0b7d820fbb7528dbff8027c736e52513992416cb37279f44d3d9dd77`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 XSS — `classic-editor.php:510` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classic-editor.php
+++ b/classic-editor.php
@@ -510 +510 @@
+						// FIX: esc_html( $editor )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="classic-editor-replace" id="classic-editor-classic" value="classic"<?php if ( $editor !== 'block' ) echo ' checked'; ?> />
```

### 🔵 XSS — `classic-editor.php:514` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classic-editor.php
+++ b/classic-editor.php
@@ -514 +514 @@
+						// FIX: esc_html( $editor )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="classic-editor-replace" id="classic-editor-block" value="block"<?php if ( $editor === 'block' ) echo ' checked'; ?> />
```

---

```
======================================
Round Summary

Target:          classic-editor
Version:         1.7.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input type="radio" name="classic-editor-replace" id="classic-editor-classic" va
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
