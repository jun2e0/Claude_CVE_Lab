# Vulnerability Scan Report — `jobwp` v2.5.0

- Generated: 2026-07-25 02:21:07Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `cda7bfd2962ddb7dbb665ce6d21ade056a977e54e128e8f793a3cd47003c9784`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `core/job_application.php:34` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/core/job_application.php
+++ b/core/job_application.php
@@ -34 +34 @@
+                                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                 $r = move_uploaded_file( $_FILES['jobwp_upload_resume']['tmp_name'], $fileName );
```

---

```
======================================
Round Summary

Target:          jobwp
Version:         2.5.0
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $r = move_uploaded_file( $_FILES['jobwp_upload_resume']['tmp_name'], $fileName )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
