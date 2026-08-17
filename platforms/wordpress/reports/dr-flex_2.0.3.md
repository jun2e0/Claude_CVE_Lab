# Vulnerability Scan Report — `dr-flex` v2.0.3

- Generated: 2026-08-17 09:49:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `296f18431f7a7e6ed76c4dde06fa1134fc9e524e1e95866d2ce47e9a4c47c001`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `components/drflex_rest_api.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/components/drflex_rest_api.php
+++ b/components/drflex_rest_api.php
@@ -159 +159 @@
+                    // FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
                     echo $body;
```

---

```
======================================
Round Summary

Target:          dr-flex
Version:         2.0.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $body;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
