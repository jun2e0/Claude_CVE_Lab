# Vulnerability Scan Report — `regenerate-thumbnails` v3.1.6

- Generated: 2026-07-22 12:00:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a3c90458d261e0b27e0f12efbd741a1a1cb9caab596c6d6564f66ddc9645d7c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `includes/class-regeneratethumbnails-rest-controller.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-regeneratethumbnails-rest-controller.php
+++ b/includes/class-regeneratethumbnails-rest-controller.php
@@ -268 +268 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-TotalPages', (int) $max_pages );
```

---

```
======================================
Round Summary

Target:          regenerate-thumbnails
Version:         3.1.6
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response->header( 'X-WP-TotalPages', (int) $max_pages );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
