# Vulnerability Scan Report — `wp-maximum-upload-file-size` v3.0.4

- Generated: 2026-07-24 11:08:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27472c77bfa7402ea8f5e892341138b4dd120eb02040dc79c7db00f792038b9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hooks.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wmufs_admin_notice_ajax_object_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wmufs_admin_notice_ajax_object_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/class-wmufs-chunk-files.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wmufs-chunk-files.php
+++ b/inc/class-wmufs-chunk-files.php
@@ -161 +161 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html( apply_filters( "async_upload_{$type}", $id ) );
```

---

```
======================================
Round Summary

Target:          wp-maximum-upload-file-size
Version:         3.0.4
Finding:         broken_access_control via authed-ajax:wmufs_admin_notice_ajax_object_save
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_wmufs_admin_notice_ajax_object_save -> wmufs_admin_notice_ajax_object_ca
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
