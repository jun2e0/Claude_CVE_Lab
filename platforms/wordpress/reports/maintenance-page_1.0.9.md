# Vulnerability Scan Report — `maintenance-page` v1.0.9

- Generated: 2026-08-10 11:02:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d93f08a7b61bb2ede46c521e6a9230d66e1e3c9c1e69de60d79b607a5710b87a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 11 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/template/maintenance-page-display.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_heading)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_background_image)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_background_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_font_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_link_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_link_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_css)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_heading)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_message)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:147` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_subscribe_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/template/maintenance-page-display.php:150` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mp_subscribe_message)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          maintenance-page
Version:         1.0.9
Finding:         xss via echo
Status:          axis_review
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      echo $title;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
