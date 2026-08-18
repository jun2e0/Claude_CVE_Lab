# Vulnerability Scan Report — `hyperpay-gateways` v6.6.0

- Generated: 2026-08-18 05:26:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `963b16472ac4b23ea0c92dd54848873bc024d018c01db1e23d2cb0df734f28a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `src/App/SavedCards.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_delete_card is [PUBLIC | HIGH] with guard=hyperpay_delete_card and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hyperpay-gateways
Version:         6.6.0
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wp_deleted = update_user_meta($customer_id, '_hyperpay_saved_cards', $saved_car
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
