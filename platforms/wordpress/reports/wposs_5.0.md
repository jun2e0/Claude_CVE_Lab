# Vulnerability Scan Report — `wposs` v5.0

- Generated: 2026-07-28 05:41:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55719cf117725177962d37cd08d2a9e7909672e375bac4c530d279c8b9ff38d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php:588` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $this)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php
+++ b/sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php
@@ -588 +588 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func($this->registered_streaming_read_callback, $curl_handle, $file_handle, $out);
```

### 🟢 RCE — `sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php:627` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $this)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php
+++ b/sdk/aliyun-oss-php-sdk/src/OSS/Http/RequestCore.php
@@ -627 +627 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func($this->registered_streaming_write_callback, $curl_handle, $written_total);
```

---

```
======================================
Round Summary

Target:          wposs
Version:         5.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      call_user_func($this->registered_streaming_read_callback, $curl_handle, $file_ha
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
