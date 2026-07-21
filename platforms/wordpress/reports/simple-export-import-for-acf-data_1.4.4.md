# Vulnerability Scan Report — `simple-export-import-for-acf-data` v1.4.4

- Generated: 2026-07-17 05:10:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3660d97ce7a8a4cb4f65edac432196dcc41dccaa256df0f6a6643cbb01783beb`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ OPEN_REDIRECT — `functions.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -33 +33 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['_wp_http_referer'], home_url() ) )
         wp_redirect( $_POST['_wp_http_referer'] );
```

### ⚪ LFI — `src/SeipImport.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/SeipImport.php
+++ b/src/SeipImport.php
@@ -42 +42 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 $content = file_get_contents($file['tmp_name']);
```

---

```
======================================
Round Summary

Target:          simple-export-import-for-acf-data
Version:         1.4.4
Finding:         open_redirect via wp_redirect
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $_POST['_wp_http_referer'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
