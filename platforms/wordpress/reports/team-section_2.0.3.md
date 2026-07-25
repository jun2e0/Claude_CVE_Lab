# Vulnerability Scan Report — `team-section` v2.0.3

- Generated: 2026-07-25 05:56:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ef1de009430df0d3d73b0096c6940df943331d77833bbc1953f7d01d7856c94`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/rootPlugin/RestApi.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tsbGetBlocks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tsbGetBlocks_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          team-section
Version:         2.0.3
Finding:         broken_access_control via authed-ajax:tsbGetBlocks
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_tsbGetBlocks -> tsbGetBlocks_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
