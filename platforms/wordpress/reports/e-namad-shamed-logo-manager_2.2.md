# Vulnerability Scan Report — `e-namad-shamed-logo-manager` v2.2

- Generated: 2026-08-18 07:11:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1b171316bb3ed154881ad4e237e66dd15d0c53a649cb05ea1b8e2e203a2ce23`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/option-page.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_e_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/option-page.php:17` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_s_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/option-page.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_z_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widget/class-widget-all.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_z_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widget/class-widget-enamad.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_z_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widget/class-widget-shamed.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_z_code)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widget/class-widget-zarrin.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ywp_esl_z_code)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          e-namad-shamed-logo-manager
Version:         2.2
Finding:         xss via echo
Status:          axis_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <textarea name="ywp_esl_e_code"><?php echo stripcslashes( get_option( 'ywp_esl_e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
