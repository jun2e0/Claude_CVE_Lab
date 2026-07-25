# Vulnerability Scan Report — `ai-alt-text-generator` v2.5.4

- Generated: 2026-07-25 16:43:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f7f9c8c33fe2df7ced70643298d159420ac914c51000761469008a32d45f9c19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-ai-alt-text-generator-restpoint.php:744` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-alt-text-generator-restpoint.php
+++ b/includes/class-ai-alt-text-generator-restpoint.php
@@ -744 +744 @@
+            // FIX: use an allowlist; validate_file($prompt) and restrict to a known base dir
             $prompt = $custom_prompt ?: $options['prompt'] ?: 'Create a SEO optimized alt text for this image. Don\'t include quotes and keep it informative and concise.';
```

### 🟢 LFI — `includes/class-ai-alt-text-generator-restpoint.php:726` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ai-alt-text-generator-restpoint.php
+++ b/includes/class-ai-alt-text-generator-restpoint.php
@@ -726 +726 @@
+// FIX: use an allowlist; validate_file($image_data) and restrict to a known base dir
 $image_data = file_get_contents($image_path);
```

---

```
======================================
Round Summary

Target:          ai-alt-text-generator
Version:         2.5.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $prompt = $custom_prompt ?: $options['prompt'] ?: 'Create a SEO optimized alt te
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
