# Vulnerability Scan Report — `baqend` v2.0.2

- Generated: 2026-08-17 10:29:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5e2332cc52d3cb3fead85fc720d03a7706e17de31bc0778bf0b24758bc1cf57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `views/dashboardWidget.php:135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/overview/speedKit.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          baqend
Version:         2.0.2
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <h4><?php echo sprintf( __( 'Current Plan: %s <small>(new plan starts on %s at %
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
