# Vulnerability Scan Report — `vk-link-target-controller` v1.10.1

- Generated: 2026-08-12 02:47:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c721c87d455a0206a2bea5bc41168b68a7a45ce05c545f4e67af3b099e7dca4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `vk-link-target-controller.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ids`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_rewrite_ids() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          vk-link-target-controller
Version:         1.10.1
Finding:         broken_access_control via unauth-ajax:ids
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      ids -> ajax_rewrite_ids()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
