# Vulnerability Scan Report — `image-upload-for-bbpress` v1.1.23

- Generated: 2026-08-03 10:40:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11a472403d89046836e27fd6dc81ea630bc0e602c3a236099fef74432bb81ef9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `bbp-image-upload.php:384` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hm_bbpui_rd_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hm_bbpui_rd_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-upload-for-bbpress
Version:         1.1.23
Finding:         broken_access_control via authed-ajax:hm_bbpui_rd_notice_hide
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_hm_bbpui_rd_notice_hide -> hm_bbpui_rd_notice_hide()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
