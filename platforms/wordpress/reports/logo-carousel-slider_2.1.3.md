# Vulnerability Scan Report — `logo-carousel-slider` v2.1.3

- Generated: 2026-09-30 10:08:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c3cf77b9d94223cbf5135fb942dd8cc1d1119e3ddc3a7907fe715b925e972681`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/lcs-shortcodes.php:212` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=lcs_logo_link)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          logo-carousel-slider
Version:         2.1.3
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo $lcs_logo_link; ?>" target="_blank"><h3 class="lcs_logo_titl
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
