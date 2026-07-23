# Vulnerability Scan Report — `colorlib-login-customizer` v2.2.1

- Generated: 2026-07-23 03:26:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `96786ab46d1931a9fdc6810e01f08df60446f88c105f15e893ff1616a80eac90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-colorlib-login-customizer-review.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:clc_epsilon_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          colorlib-login-customizer
Version:         2.2.1
Finding:         broken_access_control via authed-ajax:clc_epsilon_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_clc_epsilon_review -> ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
