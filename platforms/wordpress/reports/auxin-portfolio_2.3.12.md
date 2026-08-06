# Vulnerability Scan Report — `auxin-portfolio` v2.3.12

- Generated: 2026-08-06 05:43:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5791e83d1a66b8f1a93c6bb5ad2ae6481dd80d932766a839f99d1ff441664fbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/templates/theme-parts/entry/single-portfolio.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_overview_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/theme-parts/entry/single-portfolio.php:140` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_auxin_meta_)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/theme-parts/entry/single-portfolio.php:148` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_lunch_button_url)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/theme-parts/entry/single-portfolio.php:150` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=portfolio_metadata_launch_label)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          auxin-portfolio
Version:         2.3.12
Finding:         xss via echo
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo '<div class="entry-side-title"><h1>'. do_shortcode( $_overview_title ). '</
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
