# Vulnerability Scan Report — `themeisle-companion` v3.0.8

- Generated: 2026-07-30 04:36:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `196db36ab31ef58dd11e9c2d83eb2af6981bb2b2429c19eb2667f024750dee34`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `obfx_modules/mystock-import/init.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/obfx_modules/mystock-import/init.php
+++ b/obfx_modules/mystock-import/init.php
@@ -205 +205 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $image_id = media_handle_sideload( $file_array );
```

---

```
======================================
Round Summary

Target:          themeisle-companion
Version:         3.0.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
