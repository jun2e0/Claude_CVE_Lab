# Vulnerability Scan Report — `advanced-access-manager` v7.1.2

- Generated: 2026-07-31 04:01:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f116d3ab07f1d56b4d9430d5c38fae9c96faae43f630def867aeedb098c74368`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ RCE — `application/Backend/View.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/application/Backend/View.php
+++ b/application/Backend/View.php
@@ -154 +154 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 $response = call_user_func(
```

---

```
======================================
Round Summary

Target:          advanced-access-manager
Version:         7.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
