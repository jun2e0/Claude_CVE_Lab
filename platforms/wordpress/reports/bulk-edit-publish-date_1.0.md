# Vulnerability Scan Report — `bulk-edit-publish-date` v1.0

- Generated: 2026-08-08 05:09:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `96b0aa339a7408cc989907505bca3f6a368dbccbde43c8be9e89beac210523c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `bulk-edit-publish-date.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/bulk-edit-publish-date.php
+++ b/bulk-edit-publish-date.php
@@ -125 +125 @@
+            // FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
             printf($format, $date, $count);
```

---

```
======================================
Round Summary

Target:          bulk-edit-publish-date
Version:         1.0
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      printf($format, $date, $count);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
