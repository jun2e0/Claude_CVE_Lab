# Vulnerability Scan Report — `easy-post-submission` v2.6.0

- Generated: 2026-07-25 01:44:45Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `e23f2847e6c944bf609b8c2742c6c486794b22ee190f53a6bccc0c5bb1032148`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/client-ajax-handler.php:1087` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/client-ajax-handler.php
+++ b/includes/client-ajax-handler.php
@@ -1087 +1087 @@
+// FIX: use an allowlist; validate_file($yes_post_featured) and restrict to a known base dir
 if ( ! $yes_post_featured && 'require' === $is_allow_featured && empty( $featured_image_file ) ) {
```

---

```
======================================
Round Summary

Target:          easy-post-submission
Version:         2.6.0
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( ! $yes_post_featured && 'require' === $is_allow_featured && empty( $feature
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
