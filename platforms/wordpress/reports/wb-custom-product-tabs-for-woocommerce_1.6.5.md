# Vulnerability Scan Report — `wb-custom-product-tabs-for-woocommerce` v1.6.5

- Generated: 2026-07-23 13:35:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a536ca1579a4d2d5be1225bb37f619bbcb2c62105e402033b65eb74c5df86b6f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-wb-custom-product-tabs-for-woocommerce-feedback.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wb_cptb_submit_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax submit_feedback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wb-custom-product-tabs-for-woocommerce
Version:         1.6.5
Finding:         broken_access_control via authed-ajax:wb_cptb_submit_feedback
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wb_cptb_submit_feedback -> submit_feedback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
