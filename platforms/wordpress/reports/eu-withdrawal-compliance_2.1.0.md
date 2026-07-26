# Vulnerability Scan Report — `eu-withdrawal-compliance` v2.1.0

- Generated: 2026-07-26 03:24:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `521fe7a9e85f9491871bfe8302626094105bd0ed0ac19e74edbb2bf084aa0447`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions-handler.php:326` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:ayudawp_euw_confirm`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-admin-post handler ayudawp_euw_handle_confirm() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ayudawp_euw_confirm_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          eu-withdrawal-compliance
Version:         2.1.0
Finding:         broken_access_control via unauth-admin-post:ayudawp_euw_confirm
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      ayudawp_euw_confirm -> ayudawp_euw_handle_confirm()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
