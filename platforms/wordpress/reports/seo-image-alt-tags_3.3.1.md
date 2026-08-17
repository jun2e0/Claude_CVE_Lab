# Vulnerability Scan Report — `seo-image-alt-tags` v3.3.1

- Generated: 2026-08-17 09:49:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c67918f0bfd95977bc4de1f9d7827b3878395d678de3a23ae7dada8088d7ebe9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `classes/class-sit-scripts.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=sit_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          seo-image-alt-tags
Version:         3.3.1
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php if ( null === $sit_settings[ $key ] ) ://$ke//if (is_null($sit_settings[$k
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
