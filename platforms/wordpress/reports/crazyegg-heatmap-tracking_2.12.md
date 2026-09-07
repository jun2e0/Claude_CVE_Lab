# Vulnerability Scan Report — `crazyegg-heatmap-tracking` v2.12

- Generated: 2026-09-07 12:24:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2422d514b0fc5e0d70174ee15262c442d20b40c87ac7900f5f4509dab73b33bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `crazyegg-heatmap-tracking.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=crazy_egg_tracking_script)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          crazyegg-heatmap-tracking
Version:         2.12
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo get_option('crazy_egg_tracking_script');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
