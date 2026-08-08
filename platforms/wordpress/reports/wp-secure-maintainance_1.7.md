# Vulnerability Scan Report — `wp-secure-maintainance` v1.7

- Generated: 2026-08-08 05:09:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dab0dbdbe529b6bd4462f28eedef003a87327550a7b64d3afc56fbce1912c26b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/wpsp_functions.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpsp-background-color)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-secure-maintainance
Version:         1.7
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      background-color: <?php echo $color; ?> !important
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
