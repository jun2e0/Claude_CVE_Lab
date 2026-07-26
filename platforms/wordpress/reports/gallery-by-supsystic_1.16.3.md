# Vulnerability Scan Report — `gallery-by-supsystic` v1.16.3

- Generated: 2026-07-26 09:53:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `03c62cc0bff6fc12d412310d47c2f461a9c6678e03f66b1e6024a1ee99621757`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/GridGallery/Promo/Module.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgg-tutorial-close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax endTutorial() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gallery-by-supsystic
Version:         1.16.3
Finding:         broken_access_control via authed-ajax:sgg-tutorial-close
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sgg-tutorial-close -> endTutorial()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
