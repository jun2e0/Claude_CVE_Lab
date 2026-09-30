# Vulnerability Scan Report — `really-simple-click-to-call` v1.0.6

- Generated: 2026-09-30 05:02:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07f9521b2a763981d9fd79190787f6e569a8f54ab940dc694f8cb78105dfeebe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `really-simple-click-to-call.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=click_to_call_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          really-simple-click-to-call
Version:         1.0.6
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="tel:' . $options['click_to_call_number'] . '" onclick="ga(\'send\
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
