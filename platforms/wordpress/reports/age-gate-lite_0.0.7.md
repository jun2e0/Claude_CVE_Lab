# Vulnerability Scan Report — `age-gate-lite` v0.0.7

- Generated: 2026-09-02 01:14:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa12ac81360effc4fe217040a7228e0ab5e82d5f6972781322da5cc585176b7a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 11 |

## Findings (candidates / confirmed)

### 🔶 XSS — `age-gate-lite.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_title_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_primary_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_primary_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_primary_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_logo_img)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_main_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_description)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_yes_btn_text)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_safe_link)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_custom_success_message)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `age-gate-lite.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=agl_primary_color)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          age-gate-lite
Version:         0.0.7
Finding:         xss via echo
Status:          axis_review
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      div#agl_form h2 {color: <?php echo $agl_title_color; ?>;}
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
