# Vulnerability Scan Report — `cresta-social-share-counter` v2.9.9.7

- Generated: 2026-08-17 22:23:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5437dd5dc202c8d6b2709a1c12e7584a6b50a7862adb551b4e3d03b24a534af5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `cresta-social-share-counter.php:297` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cresta_social_shares_enable_animation)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cresta-social-share-counter
Version:         2.9.9.7
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      #crestashareicon .sbutton {clear:both;";if($enable_animation == 1) { echo 'displ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
