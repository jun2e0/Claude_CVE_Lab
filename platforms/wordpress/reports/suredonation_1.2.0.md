# Vulnerability Scan Report — `suredonation` v1.2.0

- Generated: 2026-07-29 00:03:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9c0bbebedac602a533f02bdbbb17737c1c68b9e1b7d25f817f852ab53e008ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `inc/lib/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/lib/bsf-analytics/class-bsf-analytics-events.php
+++ b/inc/lib/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

---

```
======================================
Round Summary

Target:          suredonation
Version:         1.2.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func( $this->option_resolver['update'], $key, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
