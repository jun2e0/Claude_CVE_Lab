# Vulnerability Scan Report — `math-captcha-for-elementor-forms` v1.1.0

- Generated: 2026-08-10 10:42:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b3345a70d0609466b962f82a1a59fbb584e01bfc21168edbfbe2f29947b53443`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `bs_math_captcha_for_elementor.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bs_math_captcha_for_elementor_error)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          math-captcha-for-elementor-forms
Version:         1.1.0
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $('<p id="errorcaptcha"><?php if($custom_error_message) { echo $custom_error_mes
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
