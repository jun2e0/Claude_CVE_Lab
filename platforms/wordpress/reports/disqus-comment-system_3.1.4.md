# Vulnerability Scan Report — `disqus-comment-system` v3.1.4

- Generated: 2026-08-03 00:06:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c03a258d6f921d017d037d844dcc7f4981fb033b42f78cbe2ab4efc205e7787`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `rest-api/class-disqus-rest-api.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rest-api/class-disqus-rest-api.php
+++ b/rest-api/class-disqus-rest-api.php
@@ -73 +73 @@
+            // FIX: esc_html( $json_data['verb'] )   /* or esc_attr / wp_kses_post depending on context */
             echo 'verify' === $json_data['verb'] ? $json_data['challenge'] : '';
```

---

```
======================================
Round Summary

Target:          disqus-comment-system
Version:         3.1.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo 'verify' === $json_data['verb'] ? $json_data['challenge'] : '';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
