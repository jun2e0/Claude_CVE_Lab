# Vulnerability Scan Report — `simple-header-footer-html` v1.3.0

- Generated: 2026-08-05 23:09:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86fcaad6e9d5c4f5a7dcf334ffe2c4835aae128bb2e9fd5f92f771ceefa1325b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 XSS — `simple-header-footer-html.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=injection_head_start)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-header-footer-html.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=injection_head_end)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-header-footer-html.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=injection_footer_start)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `simple-header-footer-html.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=injection_footer_end)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-header-footer-html
Version:         1.3.0
Finding:         xss via echo
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo get_option('injection_head_start'); }
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
