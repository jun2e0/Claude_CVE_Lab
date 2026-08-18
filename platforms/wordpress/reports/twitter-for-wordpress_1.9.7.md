# Vulnerability Scan Report — `twitter-for-wordpress` v1.9.7

- Generated: 2026-08-18 10:51:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40727d3f2e3148684163857bbf12076af83b63ce864f3f36bbb934b840a44aa2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `twitter.php:244` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=widget_twitter)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          twitter-for-wordpress
Version:         1.9.7
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <select id="twitter-number" name="twitter-number" value="<?php echo $options['nu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
