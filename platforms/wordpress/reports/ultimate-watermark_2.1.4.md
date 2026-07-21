# Vulnerability Scan Report — `ultimate-watermark` v2.1.4

- Generated: 2026-07-17 13:46:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6f65b14e209581b24b8574438d52bfecf8ed127421cadec821150a2bbd34d2e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `src/Ajax/WatermarkActionsHandler.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Ajax/WatermarkActionsHandler.php
+++ b/src/Ajax/WatermarkActionsHandler.php
@@ -132 +132 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize($meta_value);
```

### ⚪ LFI — `src/Integration/RestApiIntegration.php:823` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Integration/RestApiIntegration.php
+++ b/src/Integration/RestApiIntegration.php
@@ -823 +823 @@
+                // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
                 $raw_input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          ultimate-watermark
Version:         2.1.4
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $meta_value = maybe_unserialize($meta_value);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
