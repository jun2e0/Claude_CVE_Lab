# Vulnerability Scan Report — `portfolio-block` v2.1.5

- Generated: 2026-09-16 04:13:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `05b25c1f11160436d81c1ca6fa507dcb6fe752402c2cf81d702ae4432e4de708`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/rootPlugin/Ajax.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfb_get_blocks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pfb_get_blocks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portfolio-block
Version:         2.1.5
Finding:         broken_access_control via authed-ajax:pfb_get_blocks
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pfb_get_blocks -> pfb_get_blocks()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
