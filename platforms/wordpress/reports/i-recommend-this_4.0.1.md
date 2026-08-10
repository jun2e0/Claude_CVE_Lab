# Vulnerability Scan Report — `i-recommend-this` v4.0.1

- Generated: 2026-08-10 05:00:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a2886477b79e050d65d8f2a29143d7d22a59a5c2af44654b95564408a1d11ffd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `core/class-themeist-irecommendthis-ajax.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_callback is [PUBLIC | HIGH] with guard=irecommendthis-nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          i-recommend-this
Version:         4.0.1
Finding:         broken_access_control via SQL write (non-$wpdb handle)
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      'update',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
