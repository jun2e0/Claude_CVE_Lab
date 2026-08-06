# Vulnerability Scan Report — `hookmeup` v3.0

- Generated: 2026-08-06 06:09:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9daf648ff7c9a2540dff03cdc1a4a569e4fcfb19249b154ef73f8f79459ef721`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-hmu-public.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=hookmeup_)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hookmeup
Version:         3.0
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<div id="' . $hook['slug'] . '" class="hookmeup-hook">' . do_shortcode(__(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
