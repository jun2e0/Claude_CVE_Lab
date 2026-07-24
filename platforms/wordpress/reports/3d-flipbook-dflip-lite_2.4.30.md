# Vulnerability Scan Report — `3d-flipbook-dflip-lite` v2.4.30

- Generated: 2026-07-24 15:56:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `529b18303dbed53d706d4b0194509a11c67a3781f33efca51b37970c8d61da21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/post-type.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hidedflipRating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hidedflipRating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          3d-flipbook-dflip-lite
Version:         2.4.30
Finding:         broken_access_control via authed-ajax:hidedflipRating
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_hidedflipRating -> hidedflipRating()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
