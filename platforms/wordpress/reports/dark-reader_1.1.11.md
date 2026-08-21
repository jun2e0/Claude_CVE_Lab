# Vulnerability Scan Report — `dark-reader` v1.1.11

- Generated: 2026-08-21 04:19:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f3f41ae29cd496da16308565e5ebb1c094b58aaf3d2a783bda0e817cdffb8cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 8 |

## Findings (candidates / confirmed)

### 🔶 XSS — `admin/templates/tabs-content.php:1188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_exclude_all_images)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1237` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_schedule_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1248` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_schedule_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1255` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_schedule_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_schedule_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_admin_dark_mode)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1352` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_admin_dark_mode)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/templates/tabs-content.php:1364` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=dark_reader_pro_admin_dark_mode)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dark-reader
Version:         1.1.11
Finding:         xss via echo
Status:          axis_review
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      <tr class="dark-reader-logo-selectors-row" style="<?php echo get_option('dark_re
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
