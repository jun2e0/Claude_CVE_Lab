# Vulnerability Scan Report — `repeater-for-gravity-forms` v2.5.0

- Generated: 2026-07-25 06:01:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6f563c54ecd9d36abb8df5171fa1293dfaff37326c1d919697a2360d7e6b661`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `yeekit/document.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yeekit_dismiss_noty`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_noty() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          repeater-for-gravity-forms
Version:         2.5.0
Finding:         broken_access_control via authed-ajax:yeekit_dismiss_noty
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_yeekit_dismiss_noty -> dismiss_noty()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
