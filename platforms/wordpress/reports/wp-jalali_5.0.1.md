# Vulnerability Scan Report — `wp-jalali` v5.0.1

- Generated: 2026-08-04 12:23:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6603bafe28be0b21dbac61365b57f07bc0f26c283fc4370635b38fce8ae3d7c6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `widget/widget_archive.php:249` (medium confidence)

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

Target:          wp-jalali
Version:         5.0.1
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo get_archives_link($url, $text, $format, $before, $c_after);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
