# Vulnerability Scan Report — `optima-express` v8.7.0

- Generated: 2026-08-06 09:04:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `adf271c6b69988052ecf98634fb95f4fb5e0889033279418fb76474b5d372c16`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `iHomefinderEnqueueResource.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `iHomefinderAjaxHandler.php:146` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler clearCache is [NO-GUARD | HIGH] with guard=wp_ajax_ihf_clear_cache,wp_ajax_nopriv_ihf_clear_cache and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          optima-express
Version:         8.7.0
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo get_option(iHomefinderConstants::CSS_OVERRIDE_OPTION, null);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
