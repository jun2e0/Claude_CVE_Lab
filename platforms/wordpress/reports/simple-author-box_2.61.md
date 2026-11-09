# Vulnerability Scan Report — `simple-author-box` v2.61

- Generated: 2026-11-09 10:44:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ba9e3e9853d3fb2ccfedecfaea875162f821680b44b51b27a67d835aeb9f9b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-simple-author-box.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sab_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointer_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-author-box
Version:         2.61
Finding:         broken_access_control via authed-ajax:sab_dismiss_pointer
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sab_dismiss_pointer -> dismiss_pointer_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
