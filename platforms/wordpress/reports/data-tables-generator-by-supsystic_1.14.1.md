# Vulnerability Scan Report — `data-tables-generator-by-supsystic` v1.14.1

- Generated: 2026-08-12 04:51:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `568433415586d7c69acd64ed6c48be9c849abd1d8b3ca48e0b090c99103c15ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/SupsysticTables/Promo/Module.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:supsystic-tables-tutorial-close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax endTutorial() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/SupsysticTables/Promo/Module.php:200` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler endTutorial is [NO-GUARD | HIGH] with guard=wp_ajax_supsystic-tables-tutorial-close and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          data-tables-generator-by-supsystic
Version:         1.14.1
Finding:         broken_access_control via authed-ajax:supsystic-tables-tutorial-close
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_supsystic-tables-tutorial-close -> endTutorial()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
