# Vulnerability Scan Report — `video-wc-gallery` v2.9

- Generated: 2026-07-25 01:44:18Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `f4178acc8fde639dacb128bc0f34ae11fe51142925cf038b5adf4118dc342422`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/basic-setup.php:244` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_monthly_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax vwg_dismiss_monthly_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          video-wc-gallery
Version:         2.9
Finding:         broken_access_control via authed-ajax:dismiss_monthly_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_monthly_notice -> vwg_dismiss_monthly_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
