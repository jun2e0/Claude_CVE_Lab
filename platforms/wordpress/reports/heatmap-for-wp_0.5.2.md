# Vulnerability Scan Report — `heatmap-for-wp` v0.5.2

- Generated: 2026-08-09 22:32:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09c353eea1023d81cb688189d805d933e981da8fdc6a314a22f994f6235abb1c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `heatmap-for-wp.php:173` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ext_use)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          heatmap-for-wp
Version:         0.5.2
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php if ($this->get_option('ext_use')) echo $this->get_option('ext_code'); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
