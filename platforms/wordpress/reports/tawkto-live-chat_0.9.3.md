# Vulnerability Scan Report — `tawkto-live-chat` v0.9.3

- Generated: 2026-07-17 08:42:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a977a1f31cf57f97405caadbc78137466b7ec997527320f0b4128b2082ceff6`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ LFI — `tawkto.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tawkto.php
+++ b/tawkto.php
@@ -151 +151 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚪ LFI — `tawkto.php:210` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tawkto.php
+++ b/tawkto.php
@@ -210 +210 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          tawkto-live-chat
Version:         0.9.3
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $post_data = json_decode( file_get_contents( 'php://input' ), true );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
