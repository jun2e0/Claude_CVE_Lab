# Vulnerability Scan Report — `flexitype-lite` v1.0.5

- Generated: 2026-08-30 07:25:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d13a2ff8d8ae0b8adce127b40faae27295bfa7f7d3e3e9c9020c5c79f3638af6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `widgets/blog/template/blog-style-one.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_wp_attachment_image_alt)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          flexitype-lite
Version:         1.0.5
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      alt="<?php echo get_post_meta(get_post_thumbnail_id(), '_wp_attachment_image_alt
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
