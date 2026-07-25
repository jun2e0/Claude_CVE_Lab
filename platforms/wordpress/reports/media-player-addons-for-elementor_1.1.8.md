# Vulnerability Scan Report — `media-player-addons-for-elementor` v1.1.8

- Generated: 2026-07-25 05:58:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10d4a15187276185d419113cd442f741e7ae823fd37a380f2384d8a4c8640289`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `BMPAAdminMenu.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bptbGetBlocks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mpafeGetBlocks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          media-player-addons-for-elementor
Version:         1.1.8
Finding:         broken_access_control via authed-ajax:bptbGetBlocks
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_bptbGetBlocks -> mpafeGetBlocks()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
