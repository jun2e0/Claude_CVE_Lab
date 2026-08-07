# Vulnerability Scan Report — `plerdy-heatmap` v1.4.5

- Generated: 2026-08-07 09:55:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1bde1c1f5c459d0812813432336b7b144665ca977c41e9372ebe17e5d3047bbc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `plerdy_heatmap_tracking.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=plerdy_tracking_script)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `plerdy_heatmap_tracking.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=plerdy_abtracking_script)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          plerdy-heatmap
Version:         1.4.5
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo get_option('plerdy_tracking_script');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
