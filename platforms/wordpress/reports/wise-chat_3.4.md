# Vulnerability Scan Report — `wise-chat` v3.4

- Generated: 2026-08-03 07:51:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d31a6dcb18418746ca31f044b837ea3004bb0cea658a79c328b4d17d90d07844`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `src/Services/AttachmentsService.php:248` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches media_handle_sideload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/src/Services/AttachmentsService.php
+++ b/src/Services/AttachmentsService.php
@@ -248 +248 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$attachmentId = media_handle_sideload($_FILES[self::UPLOAD_FILE_NAME], 0, null, array());
```

### 🟠 FILE_UPLOAD — `src/Services/ImagesService.php:292` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches media_handle_sideload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/src/Services/ImagesService.php
+++ b/src/Services/ImagesService.php
@@ -292 +292 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$attachmentId = media_handle_sideload($_FILES[self::UPLOAD_FILE_NAME], 0, null, array());
```

### 🟡 SQLI — `src/Endpoints/Ultra/index.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Endpoints/Ultra/index.php
+++ b/src/Endpoints/Ultra/index.php
@@ -76 +76 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $dbWC->query($sql);
```

---

```
======================================
Round Summary

Target:          wise-chat
Version:         3.4
Finding:         file_upload via media_handle_sideload
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $attachmentId = media_handle_sideload($_FILES[self::UPLOAD_FILE_NAME], 0, null, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
