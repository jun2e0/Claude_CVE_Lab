# Vulnerability Scan Report — `wp-bottom-menu` v2.2.4

- Generated: 2026-08-12 04:30:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54cc2de0a29e69840019617fa41aa3b6c16a71db4d4a2092da7a934e361c6ff4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 12 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/customizer/customizer.php:538` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_display_px)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:556` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_fontsize)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:557` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_iconsize)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:558` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_textcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:559` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_htextcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:560` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_iconcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:561` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_hiconcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:562` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_bgcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:563` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_zindex)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:564` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_cart_count_bgcolor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/customizer/customizer.php:565` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_wrapper_padding)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `wp-bottom-menu.php:381` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpbottommenu_placeholder_text)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-bottom-menu
Version:         2.2.4
Finding:         xss via echo
Status:          axis_review
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      @media (max-width: <?php echo get_option( 'wpbottommenu_display_px', '1024' ); ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
