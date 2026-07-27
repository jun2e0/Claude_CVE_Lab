# Vulnerability Scan Report — `projecthuddle-child-site` v1.2.12

- Generated: 2026-07-27 06:57:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `50bcd8832c40d15da9f4281b46234c79fd98503ec04bbc14afeadfdd5d0a26b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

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
Version:         1.2.12
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      header('Access-Control-Allow-Origin: ' . $origin);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
