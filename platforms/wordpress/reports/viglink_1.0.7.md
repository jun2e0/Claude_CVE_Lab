# Vulnerability Scan Report — `viglink` v1.0.7

- Generated: 2026-12-15 10:19:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1631debd700d19e3e6477db1e3245aa1ff0b7041c651eec9a9051c19f045dba9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `viglink.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=key)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          viglink
Version:         1.0.7
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      var vglnk = { key: '<?php print addslashes( $key ); ?>' };
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
