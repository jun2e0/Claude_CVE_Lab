# Vulnerability Scan Report — `quick-view-woocommerce` v1.7

- Generated: 2026-08-11 05:52:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5240a0d6cbf6f1f7831dae9238c1b3aace14bac143f86ef57af708733afc28bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `templates/xoo-qv-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:xoo_qv_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler xoo_qv_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          quick-view-woocommerce
Version:         1.7
Finding:         broken_access_control via unauth-ajax:xoo_qv_ajax
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      xoo_qv_ajax -> xoo_qv_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
