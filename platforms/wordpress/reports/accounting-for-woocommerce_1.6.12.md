# Vulnerability Scan Report — `accounting-for-woocommerce` v1.6.12

- Generated: 2026-08-25 00:25:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d010f793570ad15ede90118ceec673b2ab4e5c4439fdc662a2f62e083a2a8a29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `views/settings-accounting-general.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=woocommerce_accounting_status)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          accounting-for-woocommerce
Version:         1.6.12
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input type="checkbox" name="woocommerce_accounting_status[<?php echo ($key_stat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
