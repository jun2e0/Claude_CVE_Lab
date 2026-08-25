# Vulnerability Scan Report — `ebay-feeds-for-wordpress` v3.4.10

- Generated: 2026-08-25 00:24:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19360153f45654a0eb1fa9b81dcbbf27fbd84344a2cf6964f92b4400958b1303`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/display.php:312` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ebay-feeds-for-wordpress-imax-max-width)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ebay-feeds-for-wordpress
Version:         3.4.10
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      max-width: <?php echo get_option('ebay-feeds-for-wordpress-imax-max-width'); ?>p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
