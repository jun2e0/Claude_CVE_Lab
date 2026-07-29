# Vulnerability Scan Report — `better-font-awesome` v2.0.4

- Generated: 2026-07-29 12:01:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fac4f51367ec56bf7ec75bfce15d4f52c2e3ae6ccbaa941acf7e61ae2f505194`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `better-font-awesome.php:184` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bfa_save_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          better-font-awesome
Version:         2.0.4
Finding:         broken_access_control via authed-ajax:bfa_save_options
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_bfa_save_options -> save_options()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
