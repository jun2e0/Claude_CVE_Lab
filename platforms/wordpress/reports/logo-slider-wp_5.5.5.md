# Vulnerability Scan Report — `logo-slider-wp` v5.5.5

- Generated: 2026-08-12 01:13:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c7e5074ac8f798c2e651a5e3066d9f6f8249c3cd1cc464217779663ddbe666f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-logo-slider-wp-public.php:500` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND,SHORTCODE, key=id)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          logo-slider-wp
Version:         5.5.5
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      //echo '<pre>';print_r($lgx_shortcodes_meta['showcase_type']);echo '</pre>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
