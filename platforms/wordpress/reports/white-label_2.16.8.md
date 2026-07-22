# Vulnerability Scan Report — `white-label` v2.16.8

- Generated: 2026-07-22 10:18:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ca076b55dd951ed0fc8fdc0474c34d37ea5d5736874d678fb02ce9b166c776e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/class-import-export.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-import-export.php
+++ b/classes/class-import-export.php
@@ -168 +168 @@
+// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 $settings = (array) json_decode(file_get_contents($import_file), true); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          white-label
Version:         2.16.8
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $settings = (array) json_decode(file_get_contents($import_file), true); // phpcs
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
