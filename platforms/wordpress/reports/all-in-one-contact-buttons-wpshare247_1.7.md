# Vulnerability Scan Report — `all-in-one-contact-buttons-wpshare247` v1.7

- Generated: 2026-08-17 09:52:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b0fa2b6f8615469e7fa4466d4fa9b21f3f8106560abed9f08bfb7ce3cdbf6ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/theme_functions.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=shake_hotline_pos)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          all-in-one-contact-buttons-wpshare247
Version:         1.7
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div id="ws247-aio-ct-button-hl" class="hotline <?php if($shake_hotline_pos==2){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
