# Vulnerability Scan Report — `guestplan-booking-widget` v1.0.11

- Generated: 2026-09-02 04:06:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7e1f1a036357317dc9ece3d21e7a5d095bd71fe1e0880a0713c5e004e01e3aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-guestplan-public.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=guestplan_auto_open)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          guestplan-booking-widget
Version:         1.0.11
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '_gstpln.open = ' . ($auto_open == 1 ? 'true' : 'false') . ';';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
