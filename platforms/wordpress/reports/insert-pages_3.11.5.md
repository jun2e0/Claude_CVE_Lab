# Vulnerability Scan Report — `insert-pages` v3.11.5

- Generated: 2026-08-18 07:43:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9213c2cdff6515aa44f78eaf695ccc4cf1635eacd982aae595672eb4251f1951`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `insert-pages.php:968` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=_wpb_post_custom_css)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `insert-pages.php:976` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=_wpb_shortcodes_custom_css)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          insert-pages
Version:         3.11.5
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $post_custom_css;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
