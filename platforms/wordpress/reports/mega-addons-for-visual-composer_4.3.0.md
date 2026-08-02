# Vulnerability Scan Report — `mega-addons-for-visual-composer` v4.3.0

- Generated: 2026-08-02 12:34:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `74a46a180f96176e53261061303ceec197cce1751c4254ac79e98d535a070369`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vc_save_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax vc_saving_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mega-addons-for-visual-composer
Version:         4.3.0
Finding:         broken_access_control via authed-ajax:vc_save_data
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_vc_save_data -> vc_saving_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
