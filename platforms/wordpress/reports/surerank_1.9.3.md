# Vulnerability Scan Report — `surerank` v1.9.3

- Generated: 2026-07-30 05:27:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2a7db86dbd63643bb372a9910c343671e12a3e26f97cea88f63efd294310bbed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `inc/import-export/utils.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $image_url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/inc/import-export/utils.php
+++ b/inc/import-export/utils.php
@@ -399 +399 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file_array['tmp_name'] = download_url( $image_url );
```

### 🟢 FILE_UPLOAD — `inc/import-export/utils.php:410` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $image_url)]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/inc/import-export/utils.php
+++ b/inc/import-export/utils.php
@@ -410 +410 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload( $file_array, 0, null );
```

### 🟢 PATH_TRAVERSAL — `inc/import-export/utils.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/import-export/utils.php
+++ b/inc/import-export/utils.php
@@ -414 +414 @@
+// FIX: sanitize_file_name( basename( $file_array['tmp_name'] ) ) + base-dir containment check
 @unlink( $file_array['tmp_name'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPressVIPMinimum.Functions.RestrictedFunctions.file_ops_unlink
```

### 🟢 RCE — `inc/lib/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/lib/bsf-analytics/class-bsf-analytics-events.php
+++ b/inc/lib/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

### ⚪ LFI — `inc/third-party-integrations/angie.php:511` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/third-party-integrations/angie.php
+++ b/inc/third-party-integrations/angie.php
@@ -511 +511 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = $ids;
```

---

```
======================================
Round Summary

Target:          surerank
Version:         1.9.3
Finding:         file_upload via download_url
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $file_array['tmp_name'] = download_url( $image_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
