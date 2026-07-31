# Vulnerability Scan Report — `sierotki` v3.4.4

- Generated: 2026-07-31 01:56:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b02fe4c6e97543cfd67430876877adcd6f534db55b218e0fa62ef3ba93788ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/iworks/orphans/class-iworks-orphans-import.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/iworks/orphans/class-iworks-orphans-import.php
+++ b/includes/iworks/orphans/class-iworks-orphans-import.php
@@ -94 +94 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( $_FILES['iworks_orphan_import_file']['tmp_name'] ), true );
```

---

```
======================================
Round Summary

Target:          sierotki
Version:         3.4.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $data = json_decode( file_get_contents( $_FILES['iworks_orphan_import_file']['tm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
