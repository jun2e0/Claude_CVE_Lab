# Vulnerability Scan Report — `visual-web-optimizer` v4.14

- Generated: 2026-09-02 06:10:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db10e1615db45f719cf3ce7d0324e50837c551135f5f461a3965617c30aa0754`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `visual-website-optimizer.php:227` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vwo_clicks)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `visual-website-optimizer.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vwo_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `visual-website-optimizer.php:250` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=vwo_id)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          visual-web-optimizer
Version:         4.14
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo get_vwo_clhf_script_common_code( $vwo_clicks );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
