# Vulnerability Scan Report — `timeline-block-block` v1.5.9

- Generated: 2026-12-15 10:20:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c17e49ea93b3331fa7ef5ba947a9f5746282bb1f2c7e7a6a223e774f32b3664a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-tlgb-promo-banner.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tlgb_dismiss_promo_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-tlgb-promo-banner.php:404` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss is [ANY-LOGGED-IN? | HIGH] with guard=tlgb_dismiss_promo and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          timeline-block-block
Version:         1.5.9
Finding:         broken_access_control via authed-ajax:tlgb_dismiss_promo_banner
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_tlgb_dismiss_promo_banner -> ajax_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
