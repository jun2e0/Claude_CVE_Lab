# Vulnerability Scan Report — `currency-converter-widget` v4.2.0

- Generated: 2026-09-02 04:05:48Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa4a08ba3bdd056774ec8f1fe844529f0d3386630ac43412ef30aa2ed3382c1e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/admin-page.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:257` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:564` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:569` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:574` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:652` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:657` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cwc_widget_options)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          currency-converter-widget
Version:         4.2.0
Finding:         xss via echo
Status:          axis_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <label class="cwc-style-option <?php echo $options['style'] === $style_key ? 'se
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
