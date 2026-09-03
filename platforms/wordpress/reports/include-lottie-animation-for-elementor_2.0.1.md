# Vulnerability Scan Report — `include-lottie-animation-for-elementor` v2.0.1

- Generated: 2026-09-03 07:54:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c97169e9c2b53d4add2fc1ac06613152025fbaf165d85d840a56dd856a92b32b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `json-based-animation-for-elementor.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jbafe_top_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax jbafe_top_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          include-lottie-animation-for-elementor
Version:         2.0.1
Finding:         broken_access_control via authed-ajax:jbafe_top_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_jbafe_top_notice -> jbafe_top_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
