# Vulnerability Scan Report — `blogger-to-wordpress-redirection` v2.3.2

- Generated: 2026-09-07 14:01:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6719d23e665cdc69d64907fc9ee5fd27e400066c9276bbb877202a452dc0be55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `b2w-redirection.php:210` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rt_b2wr_hide_notice_block`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax rt_b2wr_hide_notice_block() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blogger-to-wordpress-redirection
Version:         2.3.2
Finding:         broken_access_control via authed-ajax:rt_b2wr_hide_notice_block
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_rt_b2wr_hide_notice_block -> rt_b2wr_hide_notice_block()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
