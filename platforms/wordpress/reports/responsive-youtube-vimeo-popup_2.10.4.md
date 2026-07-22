# Vulnerability Scan Report — `responsive-youtube-vimeo-popup` v2.10.4

- Generated: 2026-07-22 08:04:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad3c3b7074ffe80a9dd3c422e7744fa593812534e26a2b3c1b574da273fafba5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `responsive-youtube-vimeo-popup.php:165` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_video_popup_review_notice_dismissal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_video_popup_dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-youtube-vimeo-popup
Version:         2.10.4
Finding:         broken_access_control via authed-ajax:wp_video_popup_review_notice_dismissal
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wp_video_popup_review_notice_dismissal -> wp_video_popup_dismiss_review_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
