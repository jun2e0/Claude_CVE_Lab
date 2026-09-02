# Vulnerability Scan Report — `aforms-form-builder-for-price-calculator-cost-estimation` v2.2.8

- Generated: 2026-09-02 05:54:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9aee5390d2e7cbb1ce0961f496046c72f56696eb0941ab4040fdd83a4e5f2f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `src/Shell/Dispatcher.php:111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Shell/Dispatcher.php
+++ b/src/Shell/Dispatcher.php
@@ -111 +111 @@
+                // FIX: use an allowlist; validate_file($path) and restrict to a known base dir
                 include($path);
```

## Cross-verified false positives

### ⚫ LFI — `src/Shell/Dispatcher.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Shell/Dispatcher.php
+++ b/src/Shell/Dispatcher.php
@@ -169 +169 @@
+                    // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
                     $input = json_decode(file_get_contents('php://input'));
```

---

```
======================================
Round Summary

Target:          aforms-form-builder-for-price-calculator-cost-estimation
Version:         2.2.8
Finding:         lfi via include/require
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      include($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
