# Vulnerability Scan Report — `wp-ever-accounting` v2.3.1

- Generated: 2026-07-26 05:46:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c781fd7be6c0804c94d0c30f486d0f778c271e5fcd73d9c3b4e635549f01ff9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/Admin/Ajax.php:671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Ajax.php
+++ b/includes/Admin/Ajax.php
@@ -671 +671 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$import_file = wp_handle_upload( $_FILES['upload'], array( 'test_form' => false ) );
```

---

```
======================================
Round Summary

Target:          wp-ever-accounting
Version:         2.3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
