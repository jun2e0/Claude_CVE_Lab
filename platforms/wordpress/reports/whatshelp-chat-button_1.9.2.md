# Vulnerability Scan Report — `whatshelp-chat-button` v1.9.2

- Generated: 2026-08-06 06:50:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac38f91bf0ef12f2c9b68f65647d3d11c8c5ab403aeb5cb429d50506e1c96700`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `whatshelp.php:172` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=whatshelp-code)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          whatshelp-chat-button
Version:         1.9.2
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo get_clean_code($dbval);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
