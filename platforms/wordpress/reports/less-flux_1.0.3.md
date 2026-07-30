# Vulnerability Scan Report — `less-flux` v1.0.3

- Generated: 2026-07-30 01:14:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f1f90a82d06c70592d7f5a41c74352c85a5836592486fc06c7a9b4af05cf6c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `src/Service/CallbackService.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/Service/CallbackService.php
+++ b/src/Service/CallbackService.php
@@ -128 +128 @@
+// FIX: sanitize_file_name( basename( $videoPath ) ) + base-dir containment check
 file_put_contents($videoPath, $optimisedVideoData);
```

---

```
======================================
Round Summary

Target:          less-flux
Version:         1.0.3
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      file_put_contents($videoPath, $optimisedVideoData);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
