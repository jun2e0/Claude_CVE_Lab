# Vulnerability Scan Report — `offload-media-cloud-storage` v1.8.1

- Generated: 2026-07-27 00:57:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efae0bccea35065ff24f836618fc240dc448df391f17e69508f1ed98fd30b26c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-acoofmf-api.php:534` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-acoofmf-api.php
+++ b/includes/class-acoofmf-api.php
@@ -534 +534 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     $movefile = wp_handle_upload( $config_file, $upload_overrides );
```

### ⚪ DESERIALIZE — `includes/class-acoofmf-api.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-acoofmf-api.php
+++ b/includes/class-acoofmf-api.php
@@ -77 +77 @@
+                // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
                 $settings = unserialize(ACOOFM_SETTINGS);
```

---

```
======================================
Round Summary

Target:          offload-media-cloud-storage
Version:         1.8.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $movefile = wp_handle_upload( $config_file, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
