# Vulnerability Scan Report — `floating-ads-bottom` v1.0.4

- Generated: 2026-08-10 10:29:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a403942d9c66bdde7c5f2416824c817c5929a1ff7babc2c75d2ee363e2559c5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `floating-ads-bottom.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=floating_ads_bottom_script)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          floating-ads-bottom
Version:         1.0.4
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php echo get_option('floating_ads_bottom_script'); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
