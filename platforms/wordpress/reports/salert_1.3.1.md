# Vulnerability Scan Report — `salert` v1.3.1

- Generated: 2026-08-09 22:35:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c948bcb5049d047dfb3b0f6bc43629149b2bc3a784cb92903ab06e00eea3f960`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/settings.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:salert_save_settings_with_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax salert_save_settings_with_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `salert.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=salert_save_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          salert
Version:         1.3.1
Finding:         broken_access_control via authed-ajax:salert_save_settings_with_ajax
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_salert_save_settings_with_ajax -> salert_save_settings_with_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
