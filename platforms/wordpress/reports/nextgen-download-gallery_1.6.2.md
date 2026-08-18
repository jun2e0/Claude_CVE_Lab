# Vulnerability Scan Report — `nextgen-download-gallery` v1.6.2

- Generated: 2026-08-18 00:24:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `274ed34acc88bef4f63bf7f4c94d4527a309b59ef202df6d973b8898dc71cdb9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class.NextGENDownloadGallery.php:439` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler nggDownloadZip is [NO-GUARD | HIGH] with guard=admin_post_ngg-download-gallery-zip,admin_post_nopriv_ngg-download-gallery-zip,wp_ajax_ngg-download-gallery-zip,wp_ajax_nopriv_ngg-download-gallery-zip and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nextgen-download-gallery
Version:         1.6.2
Finding:         broken_access_control via file write / delete
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      @unlink($filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
