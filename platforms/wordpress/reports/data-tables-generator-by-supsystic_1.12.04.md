# Vulnerability Scan Report — `data-tables-generator-by-supsystic` v1.12.04

- Generated: 2026-07-25 05:16:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e587b172df65a006a73371da368b1f4042d7f0853bd958bf5f5bbbd7d67302dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/SupsysticTables/Promo/Module.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:supsystic-tables-tutorial-close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax endTutorial() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          data-tables-generator-by-supsystic
Version:         1.12.04
Finding:         broken_access_control via authed-ajax:supsystic-tables-tutorial-close
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_supsystic-tables-tutorial-close -> endTutorial()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
