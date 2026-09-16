# Vulnerability Scan Report — `buddypress-xprofile-image-field` v3.1.0

- Generated: 2026-09-16 05:54:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b20d22d59c0b3bc3dd2255934087f18827ac28612c5622ec0fc6188fe4d64db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `bp-xprofile-image-field.php:598` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/bp-xprofile-image-field.php
+++ b/bp-xprofile-image-field.php
@@ -598 +598 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $wp_uploaded_file = wp_handle_upload( $_FILES[$field_name] );
```

### 🔶 FILE_UPLOAD — `bp-xprofile-image-field.php:570` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in bpxp_image_field_save (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `bp-xprofile-image-field.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis upload: NO-EXT-CHECK in bpxp_image_field_update_on_user_activation (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          buddypress-xprofile-image-field
Version:         3.1.0
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $wp_uploaded_file = wp_handle_upload( $_FILES[$field_name] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
