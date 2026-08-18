# Vulnerability Scan Report — `options-for-twenty-twenty` v1.6.6

- Generated: 2026-08-18 00:41:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ece02ae5fd2d0b0af5f9746ea5a882a5b1d006367e065b97200cf7189ff26700`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `options-for-twenty-twenty.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_oftt_notice_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_notice_handler() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          options-for-twenty-twenty
Version:         1.6.6
Finding:         broken_access_control via authed-ajax:dismiss_oftt_notice_handler
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_oftt_notice_handler -> ajax_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
