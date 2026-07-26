# Vulnerability Scan Report — `reset-astra-customizer` v1.0.7

- Generated: 2026-07-26 13:17:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3d3d9077b4a0dd98452378b8645f1ffea9a038c20ddc87f81e57d14dc2602d9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-astra-theme-customizer-reset.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:astra_theme_customizer_reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_customizer_reset() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          reset-astra-customizer
Version:         1.0.7
Finding:         broken_access_control via authed-ajax:astra_theme_customizer_reset
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_astra_theme_customizer_reset -> ajax_customizer_reset()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
