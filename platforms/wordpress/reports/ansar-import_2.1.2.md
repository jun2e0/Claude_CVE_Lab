# Vulnerability Scan Report — `ansar-import` v2.1.2

- Generated: 2026-08-04 07:32:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `56e5074fdefe75d355bf4fcc0f5f7d1c59b7da2fc820cf7cc933664b9803fab7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `includes/class-ansar-import.php:238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in install_demo (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-ansar-import-admin.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ansar-import-admin.php
+++ b/admin/class-ansar-import-admin.php
@@ -137 +137 @@
+        // FIX: wp_http_validate_url( $theme_data_api ) + host allowlist before the request
         $theme_data_api = wp_remote_get(esc_url_raw("https://api.themeansar.com/wp-json/wp/v2/demos/?orderby=rand&seed=$seed&per_page=12&page=$paged"), [ 'timeout' => 15 ]);
```

---

```
======================================
Round Summary

Target:          ansar-import
Version:         2.1.2
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
