# Vulnerability Scan Report — `customize-twenty-seventeen` v1.0.5

- Generated: 2026-12-13 10:09:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fc806e3188de2ba65065ab2e8b385b94c52d8f0378ee51d616ea199b9a7ca441`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 9 |

## Findings (candidates / confirmed)

### 🔶 XSS — `bt_customize_2017.php:274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:275` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:276` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:278` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:281` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:284` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `bt_customize_2017.php:287` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=boldthemes_theme_options)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `web_fonts.php:3` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=css-name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          customize-twenty-seventeen
Version:         1.0.5
Finding:         xss via echo
Status:          axis_review
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo 'body, button, input, select, textarea { font-family: "' . urldecode( $them
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
