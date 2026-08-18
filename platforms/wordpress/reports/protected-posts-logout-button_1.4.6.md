# Vulnerability Scan Report — `protected-posts-logout-button` v1.4.6

- Generated: 2026-08-18 10:54:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42b147cbb759de91391f159a2b056cdf665dee8652abf0b7996a59dbf57344e9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/pplb-options.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=pplb_pass_expires)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          protected-posts-logout-button
Version:         1.4.6
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input type="number" min="1" name="pplb_pass_expires" value="<?php echo $expire;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
