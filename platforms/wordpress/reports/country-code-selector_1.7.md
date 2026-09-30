# Vulnerability Scan Report — `country-code-selector` v1.7

- Generated: 2026-09-30 22:35:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84a5d3a662b224eb68e8422369cde77c6caff2de9fba1ef3790223894e42d46b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/class-country-code-selector-public.php:142` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=initial_country)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:253` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=initial_country)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cform7_phone_field_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:464` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cform7_phone_field_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:472` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=initial_country)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cform7_phone_field_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-country-code-selector-public.php:510` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cform7_phone_field_id)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          country-code-selector
Version:         1.7
Finding:         xss via echo
Status:          axis_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      initialCountry: "<?php echo get_option('initial_country'); ?>",
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
