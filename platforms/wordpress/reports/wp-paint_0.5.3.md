# Vulnerability Scan Report — `wp-paint` v0.5.3

- Generated: 2026-07-23 09:15:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f48ce651bcd7d6a7da27a609fc386a90c4e57612c22026912b696163956d2071`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paint.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_paint_review_later`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_paint_review_later() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-paint.php:160` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_paint_review_done`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_paint_review_done() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-paint
Version:         0.5.3
Finding:         broken_access_control via authed-ajax:wp_paint_review_later
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wp_paint_review_later -> wp_paint_review_later()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
