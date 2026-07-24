# Vulnerability Scan Report — `ezcache` v2.6.0

- Generated: 2026-07-24 00:20:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1857fd234f93c652bb06a2a258b2982c7f6b2ae981e069c61ad6ad430750ed8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/Rest/SettingsController.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Rest/SettingsController.php
+++ b/includes/Rest/SettingsController.php
@@ -207 +207 @@
+// FIX: use an allowlist; validate_file($backup) and restrict to a known base dir
 $backup = json_decode( file_get_contents( $filepath ), true );
```

---

```
======================================
Round Summary

Target:          ezcache
Version:         2.6.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
