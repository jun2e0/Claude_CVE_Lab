# Vulnerability Scan Report — `navz-photo-gallery` v3.1

- Generated: 2026-07-29 14:17:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d8b681dc2c56171cbcdf02c727b3392ff83d24b702b120b9e152aa2a7506ce16`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/acf_photo_gallery_remove_photo.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:acf_photo_gallery_remove_photo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax acf_photo_gallery_remove_photo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          navz-photo-gallery
Version:         3.1
Finding:         broken_access_control via authed-ajax:acf_photo_gallery_remove_photo
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_acf_photo_gallery_remove_photo -> acf_photo_gallery_remove_photo()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
