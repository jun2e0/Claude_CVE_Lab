# Vulnerability Scan Report — `image-optimizer-wd` v6.0.67

- Generated: 2026-07-25 01:41:19Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `d8830d860d02f54f3b694198a90c6a51b14c1c75c3d373e32f2f4defdfc15772`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `TenWebIOClass.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:onboarding_step_change`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax onBoardingStepChange() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-optimizer-wd
Version:         6.0.67
Finding:         broken_access_control via authed-ajax:onboarding_step_change
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_onboarding_step_change -> onBoardingStepChange()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
