# Vulnerability Scan Report — `getgenie` v4.5.0

- Generated: 2026-07-28 00:53:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cd8d4ccc62c742c51e41d17c7bbcfc36d4da98bf3574757436c5bd6f48a6ded`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `app/Api/UploadImage.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/app/Api/UploadImage.php
+++ b/app/Api/UploadImage.php
@@ -48 +48 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $tmp = download_url( $url );
```

### 🟢 FILE_UPLOAD — `app/Api/UploadImage.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/app/Api/UploadImage.php
+++ b/app/Api/UploadImage.php
@@ -88 +88 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload( $args, 0, $title);
```

---

```
======================================
Round Summary

Target:          getgenie
Version:         4.5.0
Finding:         file_upload via download_url
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $tmp = download_url( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
