# Vulnerability Scan Report — `video-background` v2.7.7

- Generated: 2026-09-30 11:13:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4605819a6fcd0803e4112177c53c52672a25ba1d917dc7b310b2baea1e4e4d6f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin_premium_notice.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vidbg_dismiss_premium_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax vidbg_dismiss_premium_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          video-background
Version:         2.7.7
Finding:         broken_access_control via authed-ajax:vidbg_dismiss_premium_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_vidbg_dismiss_premium_notice -> vidbg_dismiss_premium_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
