# Vulnerability Scan Report — `responsive-cookie-consent` v2.1

- Generated: 2026-08-20 05:42:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9339273676dd3dd28ea5cb1cd565b07ccbcef9e19018b29e5ef6f902c7735c90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `rcc.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=rcc_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-cookie-consent
Version:         2.1
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo (isset($rcc_options[$option])) ? $rcc_options[$option] : $defaults[$option]
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
