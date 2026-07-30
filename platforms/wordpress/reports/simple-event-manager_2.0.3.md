# Vulnerability Scan Report — `simple-event-manager` v2.0.3

- Generated: 2026-07-30 01:14:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `784ef1bcaf48f82c3277d05221aac13a3d4ef95720db58b7b6e3c6ab2a0ea92b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:filter_events`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler simevema_filter_events_ajax_handler() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-event-manager
Version:         2.0.3
Finding:         broken_access_control via unauth-ajax:filter_events
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      filter_events -> simevema_filter_events_ajax_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
