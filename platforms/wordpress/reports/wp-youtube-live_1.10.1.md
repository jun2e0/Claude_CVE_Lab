# Vulnerability Scan Report — `wp-youtube-live` v1.10.1

- Generated: 2026-08-04 11:56:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17fa38f5a21d4aafc5ee3064cfc85268d7844d3266eb5092da3eb80571909e7e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin.php:455` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_youtube_live_dismiss_notice_1714`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wp_youtube_live_dismiss_notice_1714() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-youtube-live
Version:         1.10.1
Finding:         broken_access_control via authed-ajax:wp_youtube_live_dismiss_notice_1714
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wp_youtube_live_dismiss_notice_1714 -> wp_youtube_live_dismiss_notice_17
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
