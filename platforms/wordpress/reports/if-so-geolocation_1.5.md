# Vulnerability Scan Report — `if-so-geolocation` v1.5

- Generated: 2026-08-13 01:03:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17792e3c8fd1689d386b5ceaeaa64dd93afd9919574de2fe17e709bbabcd0a54`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `services/geo-request-log-service.class.php:117` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/services/geo-request-log-service.class.php
+++ b/services/geo-request-log-service.class.php
@@ -117 +117 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 fwrite($file, $logline);
```

### 🔶 FILE_UPLOAD — `services/geo-request-log-service.class.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in log_geo_request (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          if-so-geolocation
Version:         1.5
Finding:         path_traversal via fwrite
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      fwrite($file, $logline);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
