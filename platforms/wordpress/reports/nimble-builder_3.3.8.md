# Vulnerability Scan Report — `nimble-builder` v3.3.8

- Generated: 2026-07-23 08:08:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `599ec6cb417c2d3e65485f328d0a7cf67885f86cb066b323bdf54eb29d8be0bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `inc/sektions/_front_dev_php/_constants_and_helper_functions/0_0_3_images_and_videos_helpers.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $img_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/sektions/_front_dev_php/_constants_and_helper_functions/0_0_3_images_and_videos_helpers.php
+++ b/inc/sektions/_front_dev_php/_constants_and_helper_functions/0_0_3_images_and_videos_helpers.php
@@ -232 +232 @@
+// FIX: sanitize_file_name( basename( $file_array['tmp_name'] ) ) + base-dir containment check
 @unlink( $file_array['tmp_name'] );
```

### 🟢 DESERIALIZE — `inc/sektions/_front_dev_php/_constants_and_helper_functions/0_9_0_0_sektions_functions_seks_post_set_get.php:300` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $skope_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/sektions/_front_dev_php/_constants_and_helper_functions/0_9_0_0_sektions_functions_seks_post_set_get.php
+++ b/inc/sektions/_front_dev_php/_constants_and_helper_functions/0_9_0_0_sektions_functions_seks_post_set_get.php
@@ -300 +300 @@
+// FIX: json_decode($seks_data) OR unserialize($seks_data, ['allowed_classes' => false])
 $seks_data = maybe_unserialize( $post->post_content );
```

### 🟢 PATH_TRAVERSAL — `inc/sektions/ccat-constants-and-helper-functions.php:496` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $img_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/sektions/ccat-constants-and-helper-functions.php
+++ b/inc/sektions/ccat-constants-and-helper-functions.php
@@ -496 +496 @@
+// FIX: sanitize_file_name( basename( $file_array['tmp_name'] ) ) + base-dir containment check
 @unlink( $file_array['tmp_name'] );
```

### 🟢 DESERIALIZE — `inc/sektions/ccat-constants-and-helper-functions.php:4821` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $skope_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/sektions/ccat-constants-and-helper-functions.php
+++ b/inc/sektions/ccat-constants-and-helper-functions.php
@@ -4821 +4821 @@
+// FIX: json_decode($seks_data) OR unserialize($seks_data, ['allowed_classes' => false])
 $seks_data = maybe_unserialize( $post->post_content );
```

### ⚪ RCE — `inc/czr-base-fmk/czr-base-fmk.php:732` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/czr-base-fmk/czr-base-fmk.php
+++ b/inc/czr-base-fmk/czr-base-fmk.php
@@ -732 +732 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $html ) + allowlist
                     $html .= call_user_func_array( $input_data[ 'tmpl_callback' ], array( $input_data ) );
```

### ⚪ DESERIALIZE — `inc/sektions/ccat-czr-sektions.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/sektions/ccat-czr-sektions.php
+++ b/inc/sektions/ccat-czr-sektions.php
@@ -66 +66 @@
+            // FIX: json_decode($seks_data) OR unserialize($seks_data, ['allowed_classes' => false])
             $seks_data = maybe_unserialize( $post_object->post_content );
```

## Cross-verified false positives

### ⚫ SSRF — `inc/sektions/ccat-constants-and-helper-functions.php:3540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/sektions/ccat-constants-and-helper-functions.php
+++ b/inc/sektions/ccat-constants-and-helper-functions.php
@@ -3540 +3540 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_get( NIMBLE_DATA_API_URL_V2, $query_params );
```

---

```
======================================
Round Summary

Target:          nimble-builder
Version:         3.3.8
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      @unlink( $file_array['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
