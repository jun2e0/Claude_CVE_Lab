# Vulnerability Scan Report — `flowforms` v1.1.2

- Generated: 2026-07-18 07:11:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `254baf850d6b191f0d0b8d5a2e958c5bd3e8439a95f438a21262aabfd36a0061`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ LFI — `includes/class-rest-api.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest-api.php
+++ b/includes/class-rest-api.php
@@ -235 +235 @@
+    // FIX: use an allowlist; validate_file($design) and restrict to a known base dir
     $design = require $file;
```

### ⚪ LFI — `includes/class-rest-api.php:264` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest-api.php
+++ b/includes/class-rest-api.php
@@ -264 +264 @@
+    // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
     $settings = require $file;
```

### ⚪ LFI — `includes/class-rest-api.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest-api.php
+++ b/includes/class-rest-api.php
@@ -452 +452 @@
+      // FIX: use an allowlist; validate_file($form_data) and restrict to a known base dir
       $form_data = require FLOWFORMS_PATH . 'includes/defaults/form-data.php';
```

---

```
======================================
Round Summary

Target:          flowforms
Version:         1.1.2
Finding:         lfi via include/require
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $design = require $file;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
