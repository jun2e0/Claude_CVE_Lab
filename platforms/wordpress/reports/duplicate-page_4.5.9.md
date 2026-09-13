# Vulnerability Scan Report — `duplicate-page` v4.5.9

- Generated: 2026-09-13 03:18:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `021efd37f011dbee266de4007fa12b4747f0aaa340049179cbad13518ac3e2d1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `duplicatepage.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mk_dp_close_dp_help`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mk_dp_close_dp_help() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          duplicate-page
Version:         4.5.9
Finding:         broken_access_control via authed-ajax:mk_dp_close_dp_help
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_mk_dp_close_dp_help -> mk_dp_close_dp_help()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
