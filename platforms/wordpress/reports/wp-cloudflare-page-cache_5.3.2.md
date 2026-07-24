# Vulnerability Scan Report — `wp-cloudflare-page-cache` v5.3.2

- Generated: 2026-07-24 11:00:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5034927073cae9af73e54869a5d9d54af2fa1d56f7c666f836caf2f6fd0c1449`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `assets/advanced-cache.php:1128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/assets/advanced-cache.php
+++ b/assets/advanced-cache.php
@@ -1128 +1128 @@
+// FIX: sanitize_file_name( basename( $bytes_written ) ) + base-dir containment check
 $bytes_written = fwrite( $socket, $request );
```

---

```
======================================
Round Summary

Target:          wp-cloudflare-page-cache
Version:         5.3.2
Finding:         path_traversal via fwrite
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $bytes_written = fwrite( $socket, $request );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
