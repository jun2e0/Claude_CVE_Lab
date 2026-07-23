# Vulnerability Scan Report — `woolementor` v4.31

- Generated: 2026-07-23 12:18:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `58c8553f69fb03212dda97a1a73fde78cec51a3dfae95076e4bb237136aef7cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Notice.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:codesigner_bfcm_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hide_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woolementor
Version:         4.31
Finding:         broken_access_control via authed-ajax:codesigner_bfcm_hide_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_codesigner_bfcm_hide_notice -> hide_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
