# Vulnerability Scan Report — `instant-images` v7.2.0

- Generated: 2026-07-30 04:32:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d8f1b303f1868b294704d1782b463f53416e28401d4d37bdee13568e8a4a34b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `api/download.php:135` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/api/download.php
+++ b/api/download.php
@@ -135 +135 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $mirror = wp_upload_bits( $name, null, wp_remote_retrieve_body( $response ) );
```

### 🟢 FILE_UPLOAD — `api/download.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/api/download.php
+++ b/api/download.php
@@ -160 +160 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $image_id = wp_insert_attachment( $attachment, $mirror['file'], $parent_id );
```

### 🟢 SSRF — `api/download.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/api/download.php
+++ b/api/download.php
@@ -291 +291 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $url );
```

---

```
======================================
Round Summary

Target:          instant-images
Version:         7.2.0
Finding:         file_upload via wp_upload_bits
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $mirror = wp_upload_bits( $name, null, wp_remote_retrieve_body( $response ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
