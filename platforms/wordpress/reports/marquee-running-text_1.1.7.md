# Vulnerability Scan Report — `marquee-running-text` v1.1.7

- Generated: 2026-08-06 06:08:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3d698baff47b834a83c9ac191bf6718943c490d88ba2c95d6139fe14c9dca2c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `marquee_running_text.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mrt_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax mrt_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `marquee_running_text.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler mrt_dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=mrt_dismiss_notice_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          marquee-running-text
Version:         1.1.7
Finding:         broken_access_control via authed-ajax:mrt_dismiss_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_mrt_dismiss_notice -> mrt_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
