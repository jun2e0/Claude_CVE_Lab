# Vulnerability Scan Report — `superb-recent-posts-with-thumbnail-images` v1.5.0

- Generated: 2026-08-10 04:00:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce265e3057131f8c65e9678602c237a544278dac9919d7766f92c7c0a119efbd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `recommender/recommender.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler MaybeDismissNotice is [ANY-LOGGED-IN? | HIGH] with guard=spbrec_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          superb-recent-posts-with-thumbnail-images
Version:         1.5.0
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_user_meta(get_current_user_id(), self::PREFIX . $notice_id, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
