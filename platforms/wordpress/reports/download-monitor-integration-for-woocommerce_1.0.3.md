# Vulnerability Scan Report — `download-monitor-integration-for-woocommerce` v1.0.3

- Generated: 2026-08-24 00:55:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `059da111451093c3657669afb2cc518f4759ffe4c3f63a8a37896026ae9c96d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-dlm-wc-modal.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dlm_woo_lock_modal`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler xhr_no_access_modal() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          download-monitor-integration-for-woocommerce
Version:         1.0.3
Finding:         broken_access_control via unauth-ajax:dlm_woo_lock_modal
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      dlm_woo_lock_modal -> xhr_no_access_modal()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
