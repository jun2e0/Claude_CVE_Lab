# Vulnerability Scan Report — `motors-vin-decoder` v1.1.3

- Generated: 2026-08-27 00:22:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27e8176255ab1851c452d38748144526dcecd2a91b5d83f625b96d2e2b69c74d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/stm_auto_complete_settings.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=stm_vin_method_name)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/stm_auto_complete_settings.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=stm_vin_method_name)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          motors-vin-decoder
Version:         1.1.3
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div class="stm-dashboard-provider-bottom-state <?php if (get_option('stm_vin_me
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
