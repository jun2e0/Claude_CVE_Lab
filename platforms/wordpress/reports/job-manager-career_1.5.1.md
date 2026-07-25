# Vulnerability Scan Report — `job-manager-career` v1.5.1

- Generated: 2026-07-25 03:00:26Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `24da8f8d35c601cc99eb426ef021b8af51d1d87ed18a9b64116b82952bd826fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-thjmf.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thjmf_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thjmf_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          job-manager-career
Version:         1.5.1
Finding:         broken_access_control via authed-ajax:thjmf_deactivation_reason
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_thjmf_deactivation_reason -> thjmf_deactivation_reason()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
