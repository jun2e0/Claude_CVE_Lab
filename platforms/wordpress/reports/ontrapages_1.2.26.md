# Vulnerability Scan Report — `ontrapages` v1.2.26

- Generated: 2026-07-26 04:26:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ac8381f69350ca0aac8f3eaf142c57c91ce676be276b0e94fef8f9b7fd896b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `OPCoreFunctions.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/OPCoreFunctions.php
+++ b/OPCoreFunctions.php
@@ -46 +46 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_get( $url, array(
```

---

```
======================================
Round Summary

Target:          ontrapages
Version:         1.2.26
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return wp_remote_get( $url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
