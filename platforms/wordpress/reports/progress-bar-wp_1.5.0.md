# Vulnerability Scan Report — `progress-bar-wp` v1.5.0

- Generated: 2026-08-18 07:12:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f44c5c8d15ea32c73ec742a506e050cf7bcbbe5e8dadac4f294ab1fbefcbfa96`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ink/install/installation.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dazz_pb_b_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dazz_pb_b_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          progress-bar-wp
Version:         1.5.0
Finding:         broken_access_control via authed-ajax:dazz_pb_b_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dazz_pb_b_dismiss_review -> dazz_pb_b_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
