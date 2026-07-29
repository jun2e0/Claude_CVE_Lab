# Vulnerability Scan Report — `download-after-email` v2.1.10

- Generated: 2026-07-29 06:08:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d17c7ab4713fc10a57f018e83c2160c238987af4beb05d96a18f35ac13e782b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/shortcodes.php:418` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dae_send_downloadlink`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler dae_send_downloadlink() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          download-after-email
Version:         2.1.10
Finding:         broken_access_control via unauth-ajax:dae_send_downloadlink
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      dae_send_downloadlink -> dae_send_downloadlink()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
