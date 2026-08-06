# Vulnerability Scan Report — `web-stat` v2.6

- Generated: 2026-08-06 09:05:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bec6be839c0f79528f6651e786139152dd84fef69c3a5e0a83aaf5e51cd87434`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Web-Stat.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_ajax_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_ajax_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          web-stat
Version:         2.6
Finding:         broken_access_control via authed-ajax:handle_ajax_data
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_handle_ajax_data -> handle_ajax_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
