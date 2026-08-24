# Vulnerability Scan Report — `popular-authors` v1.5.0

- Generated: 2026-08-23 23:10:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `189df527d9c6003f664a615bf63e2364307f95358a32f54caf7879f395c623d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/frontend/class-display.php:237` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND,SHORTCODE, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          popular-authors
Version:         1.5.0
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
