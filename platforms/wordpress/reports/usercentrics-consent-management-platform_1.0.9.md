# Vulnerability Scan Report — `usercentrics-consent-management-platform` v1.0.9

- Generated: 2026-08-18 07:12:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `567df67db4fd0979b673db7f7ebc167b64f8aebb65008561fa6e9a032a7c7569`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-usercentrics-public.php:149` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_gtm_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-usercentrics-public.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_gtm_id)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          usercentrics-consent-management-platform
Version:         1.0.9
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      })(window, document, 'script', 'dataLayer', '<?php echo $gtm; ?>');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
