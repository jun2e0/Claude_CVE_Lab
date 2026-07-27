# Vulnerability Scan Report — `universally-language-translation-multilingual-tool` v1.0.8

- Generated: 2026-07-27 12:03:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d7cc2906211112639661a5792e8b16d6b87fdd5c0dc7766c13e6a709b0ce2f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `panel/src/Panel.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/panel/src/Panel.php
+++ b/panel/src/Panel.php
@@ -540 +540 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          universally-language-translation-multilingual-tool
Version:         1.0.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
