# Vulnerability Scan Report — `product-layouts` v1.4.3

- Generated: 2026-07-17 11:40:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c9c178adab05e3091c4abd8c721a9f568c317a0f5f82af48e23ec473048141d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `Includes/Admin/Ajax.php:293` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/Includes/Admin/Ajax.php
+++ b/Includes/Admin/Ajax.php
@@ -293 +293 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		move_uploaded_file($files, $folder . $filename);
```

---

```
======================================
Round Summary

Target:          product-layouts
Version:         1.4.3
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      move_uploaded_file($files, $folder . $filename);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
