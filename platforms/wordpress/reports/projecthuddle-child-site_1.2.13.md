# Vulnerability Scan Report — `projecthuddle-child-site` v1.2.13

- Generated: 2026-09-03 09:56:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b337674c43be302bd523a4678f3eb164e3d0f6b6aaf46d832f931cbd1a7d57a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `ph-child-rest-api.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/ph-child-rest-api.php
+++ b/ph-child-rest-api.php
@@ -94 +94 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: ' . $origin);
```

---

```
======================================
Round Summary

Target:          projecthuddle-child-site
Version:         1.2.13
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      header('Access-Control-Allow-Origin: ' . $origin);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
