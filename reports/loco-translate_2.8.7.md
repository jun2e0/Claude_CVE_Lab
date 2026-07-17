# Vulnerability Scan Report — `loco-translate` v2.8.7

- Generated: 2026-07-17 02:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f87c3c5b767d6bdd462c3a76e26ba89f5299919f3b67952a0bb0e1529b6da13`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ OPEN_REDIRECT — `src/admin/file/HeadController.php:97` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/admin/file/HeadController.php
+++ b/src/admin/file/HeadController.php
@@ -97 +97 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
                 if( wp_redirect($_SERVER['REQUEST_URI']) ){
```

### ⚪ LFI — `src/mvc/PostParams.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/mvc/PostParams.php
+++ b/src/mvc/PostParams.php
@@ -46 +46 @@
+            // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
             $raw = (string) file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          loco-translate
Version:         2.8.7
Finding:         open_redirect via wp_redirect
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if( wp_redirect($_SERVER['REQUEST_URI']) ){
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
