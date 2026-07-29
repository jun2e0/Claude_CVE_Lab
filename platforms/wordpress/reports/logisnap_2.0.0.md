# Vulnerability Scan Report — `logisnap` v2.0.0

- Generated: 2026-07-29 23:18:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c0b3cbafbf3b75decab2139c4657c24394bccd60205402c51e5837aaabb33c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-lss-woocommerce.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:lss_save_parcel_pickup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler save_parcel_pickup_to_session() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          logisnap
Version:         2.0.0
Finding:         broken_access_control via unauth-ajax:lss_save_parcel_pickup
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      lss_save_parcel_pickup -> save_parcel_pickup_to_session()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
