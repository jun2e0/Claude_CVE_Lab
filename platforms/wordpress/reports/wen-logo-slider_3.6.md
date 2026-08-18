# Vulnerability Scan Report — `wen-logo-slider` v3.6

- Generated: 2026-08-18 10:53:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba295aa55a57e4ab29927aa74d40d7c7c3f662fe7231b1e3db6e66d7163a1e88`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/class-wen-logo-slider-shortcode.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-wen-logo-slider-shortcode.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=id)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wen-logo-slider
Version:         3.6
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo ($slider_settings['direction'] == 1) ? 'dir="rtl"' : "";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
