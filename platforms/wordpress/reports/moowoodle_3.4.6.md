# Vulnerability Scan Report — `moowoodle` v3.4.6

- Generated: 2026-07-30 00:37:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cf1012110eb19546827c4d2c4ae2b849662f8748a04a3c769ee188b34824c82`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `classes/RestAPI/Controllers/TestConnection.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/RestAPI/Controllers/TestConnection.php
+++ b/classes/RestAPI/Controllers/TestConnection.php
@@ -95 +95 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
         return rest_ensure_response( call_user_func_array( array( $this, $action ), $action_args[ $action ] ?? array() ) );
```

---

```
======================================
Round Summary

Target:          moowoodle
Version:         3.4.6
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return rest_ensure_response( call_user_func_array( array( $this, $action ), $act
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
