# Vulnerability Scan Report — `audience-analytics-by-quantcast` v1.0.1

- Generated: 2026-08-19 13:53:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `990124c2b05041844d556abad0ceff6a361c2e93fa211dc8ac641aaff7338c48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `audience-analytics.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wp-quantcast_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `audience-analytics.php:168` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wp-quantcast_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          audience-analytics-by-quantcast
Version:         1.0.1
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      qacct:"<?php echo $setting['qc-pcode']; ?>",
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
