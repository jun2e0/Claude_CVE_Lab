# Vulnerability Scan Report — `sticky-social-link` v2.0.1

- Generated: 2026-08-19 13:53:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a34ec0d868d10f1e7ffcee8387ba4399fdd5dca2d7d3d0990904860d8cecab4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `sticky-social-link.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=sslink-menubgcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `sticky-social-link.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=sslink-iconbgcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `sticky-social-link.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=sslink-iconhovercolor)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sticky-social-link
Version:         2.0.1
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      --sslinkPrimaryColor: <?php print get_option('sslink-menubgcolor'); ?>;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
