# Vulnerability Scan Report — `taxonomy-chain-menu` v2.0.9

- Generated: 2026-08-26 22:56:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be85f0222d44001845b46e5139aba36478a1fed86acdea7aeaa0952b98f4fb9a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:taxonomy_chain_menu`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_chain_item() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          taxonomy-chain-menu
Version:         2.0.9
Finding:         broken_access_control via unauth-ajax:taxonomy_chain_menu
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      taxonomy_chain_menu -> get_chain_item()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
