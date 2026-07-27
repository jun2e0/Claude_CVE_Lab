# Vulnerability Scan Report — `legal-pages` v1.6.2

- Generated: 2026-07-27 02:48:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7a661f264e91d6bda7d99809dbe5b0c55b1326f94bea897c231b9316ae78588`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `app/Models/Settings.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/app/Models/Settings.php
+++ b/app/Models/Settings.php
@@ -190 +190 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitized[ $key ] ) + allowlist
 $sanitized[ $key ] = isset( $data[ $key ] ) ? call_user_func( $sanitizer, $data[ $key ] ) : '';
```

### 🟢 RCE — `app/Models/Settings.php:295` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/app/Models/Settings.php
+++ b/app/Models/Settings.php
@@ -295 +295 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $callback, $params[ $key ] );
```

### 🟢 RCE — `app/Models/Settings.php:351` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/app/Models/Settings.php
+++ b/app/Models/Settings.php
@@ -351 +351 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitized[ $key ] ) + allowlist
 $sanitized[ $key ] = call_user_func( $callback, $params[ $key ] );
```

---

```
======================================
Round Summary

Target:          legal-pages
Version:         1.6.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $sanitized[ $key ] = isset( $data[ $key ] ) ? call_user_func( $sanitizer, $data[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
