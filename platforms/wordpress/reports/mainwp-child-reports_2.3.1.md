# Vulnerability Scan Report — `mainwp-child-reports` v2.3.1

- Generated: 2026-07-28 12:47:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84d021298a26f444495707e1536d57eff61fb2d9114fbd5097c41396b5723333`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `classes/class-connector.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $callback)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-connector.php
+++ b/classes/class-connector.php
@@ -127 +127 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 return call_user_func_array( $callback, func_get_args() );
```

### 🟢 RCE — `classes/class-filter-input.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $var)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-filter-input.php
+++ b/classes/class-filter-input.php
@@ -105 +105 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result          = call_user_func( $filter_callback, $var );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-live-update.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mainwp_stream_enable_live_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enable_live_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mainwp-child-reports
Version:         2.3.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      return call_user_func_array( $callback, func_get_args() );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
