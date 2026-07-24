# Vulnerability Scan Report — `advanced-access-manager` v7.1.2

- Generated: 2026-07-24 13:31:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f116d3ab07f1d56b4d9430d5c38fae9c96faae43f630def867aeedb098c74368`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `application/Backend/View.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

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
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = call_user_func(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
