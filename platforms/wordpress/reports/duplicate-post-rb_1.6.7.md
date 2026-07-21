# Vulnerability Scan Report — `duplicate-post-rb` v1.6.7

- Generated: 2026-07-20 15:51:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad8d73c5886d06e374be2d851f621e275f5c8da75a70de21e8832c90cb09b48f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/restapi/REST_Profile_Import_Controller.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/restapi/REST_Profile_Import_Controller.php
+++ b/src/restapi/REST_Profile_Import_Controller.php
@@ -122 +122 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents( $file['tmp_name'] );
```

### 🟠 PATH_TRAVERSAL — `src/restapi/REST_Profile_Import_Controller.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/restapi/REST_Profile_Import_Controller.php
+++ b/src/restapi/REST_Profile_Import_Controller.php
@@ -166 +166 @@
+        // FIX: sanitize_file_name( basename( $file['tmp_name'] ) ) + base-dir containment check
         @unlink( $file['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          duplicate-post-rb
Version:         1.6.7
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $file_content = file_get_contents( $file['tmp_name'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
