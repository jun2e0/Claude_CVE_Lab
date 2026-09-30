# Vulnerability Scan Report — `templateberg` v2.0.0

- Generated: 2026-09-30 22:35:51Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6ab4304f53c37f722cb4086936b8835cce4b5c4f9a3d3b231af8f6898b10ee1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/lists/templates/current-theme.php:336` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=templateberg_ct_)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/lists/templates/gutenberg.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=templateberg_gt_max)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/lists/templates/theme.php:285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=templateberg_tt_max)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          templateberg
Version:         2.0.0
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo templateberg_pagination( $templateberg_paged, $templateberg_max_pages ); //
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
