# Vulnerability Scan Report — `table-for-divi` v1.4.0

- Generated: 2026-09-06 04:07:17Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cebea929f22aca28ccb91f1b5bd61c1fc436626a26f41d79a52870ba23a1bba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/TFDT_Initialize.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfdt_dismiss_review_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tfdt_dismiss_review_notification() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          table-for-divi
Version:         1.4.0
Finding:         broken_access_control via authed-ajax:tfdt_dismiss_review_notification
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_tfdt_dismiss_review_notification -> tfdt_dismiss_review_notification()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
