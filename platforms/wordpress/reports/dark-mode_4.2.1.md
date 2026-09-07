# Vulnerability Scan Report — `dark-mode` v4.2.1

- Generated: 2026-09-07 12:23:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2bb5a453ece1200ae3469485c2d988b63d7a71c7017551af48d3fbf3d51e5a1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hooks.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_markdown_editor_update_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_update_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dark-mode
Version:         4.2.1
Finding:         broken_access_control via authed-ajax:wp_markdown_editor_update_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wp_markdown_editor_update_notice -> handle_update_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
