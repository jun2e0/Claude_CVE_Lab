# Vulnerability Scan Report — `accessible-poetry` v5.4.0

- Generated: 2026-08-12 01:38:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07c0a37e795a268958d669cadd6438dec06d19a07130711c01f7d4b7e3129aad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 10 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/panel.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:acwp_toolbar_connect_callback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler acwp_toolbar_connect_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/panel.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:acwp_toolbar_connect_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax acwp_toolbar_connect_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/assets.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_readable_custom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/assets.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_readable_custom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/styles.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_contrast_links)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_toolbar_side)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_toolbar_side)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:75` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_hide_icons)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_statement)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_feedback)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:109` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_sitemap)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/toolbar.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=acwp_hide_icons)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          accessible-poetry
Version:         5.4.0
Finding:         broken_access_control via unauth-ajax:acwp_toolbar_connect_callback
Status:          authz_review
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      acwp_toolbar_connect_callback -> acwp_toolbar_connect_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
