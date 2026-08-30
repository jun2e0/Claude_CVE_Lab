# Vulnerability Scan Report — `responsive-facebook-like-box` v3.1.0

- Generated: 2026-08-30 23:36:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97f869d5ee9d213875d1bb720d9aa15724e0dad739c30e0182828f5abb037b60`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/shortcode.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=widget_themater_facebook)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/shortcode.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=widget_themater_facebook)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/shortcode.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=widget_themater_facebook)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/shortcode.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=widget_themater_facebook)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/shortcode.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=widget_themater_facebook)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-facebook-like-box
Version:         3.1.0
Finding:         xss via echo
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <div class="fb-like-box" data-href="<?php echo $widget_themater_facebook[2]['url
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
