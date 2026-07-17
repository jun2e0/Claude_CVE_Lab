# Vulnerability Scan Report — `calliope-media-import-export` v1.7.28

- Generated: 2026-07-17 05:10:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24f9173f2359ee657d62cf98df05a1b4e8c4c29618511d48ad47538a48b9199a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ RCE — `includes/class-exporter.php:704` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-exporter.php
+++ b/includes/class-exporter.php
@@ -704 +704 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func( $definition['resolver'], $attachment, $context, $definition );
```

### ⚪ PATH_TRAVERSAL — `includes/class-importer.php:2456` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-importer.php
+++ b/includes/class-importer.php
@@ -2456 +2456 @@
+        // FIX: sanitize_file_name( basename( $tmp_name ) ) + base-dir containment check
         if ( ! @rename( $tmp_name, $target_path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
```

### ⚪ PATH_TRAVERSAL — `includes/class-importer.php:2457` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-importer.php
+++ b/includes/class-importer.php
@@ -2457 +2457 @@
+            // FIX: sanitize_file_name( basename( $tmp_name ) ) + base-dir containment check
             if ( ! @copy( $tmp_name, $target_path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
```

---

```
======================================
Round Summary

Target:          calliope-media-import-export
Version:         1.7.28
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $value = call_user_func( $definition['resolver'], $attachment, $context, $defini
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
