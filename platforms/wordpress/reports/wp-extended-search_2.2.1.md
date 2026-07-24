# Vulnerability Scan Report — `wp-extended-search` v2.2.1

- Generated: 2026-07-24 04:44:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60f95707cdcbc309c3828724f668e0887c71ef7d6ed43cb138fa7e970db8e577`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wpes-admin.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpes_dismiss_recommendations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_recommendations() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-extended-search
Version:         2.2.1
Finding:         broken_access_control via authed-ajax:wpes_dismiss_recommendations
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpes_dismiss_recommendations -> dismiss_recommendations()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
