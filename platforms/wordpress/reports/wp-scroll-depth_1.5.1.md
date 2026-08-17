# Vulnerability Scan Report — `wp-scroll-depth` v1.5.1

- Generated: 2026-08-17 04:04:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1c06e2cca8c833a1af740c91573edf866f2f11bd72f2ecf5309000955a7cb03`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `wp-scroll-depth.php:173` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=option_fields)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `wp-scroll-depth.php:179` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=option_fields)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-scroll-depth
Version:         1.5.1
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo  $declaration . "['" . $v . "']" . ",\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
