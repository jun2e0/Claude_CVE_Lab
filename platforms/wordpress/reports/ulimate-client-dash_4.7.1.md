# Vulnerability Scan Report — `ulimate-client-dash` v4.7.1

- Generated: 2026-08-04 11:56:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7edcd663e79847e035e280017cfec98e49377a71f350c558aab7095cefe69bc7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 36 |

## Findings (candidates / confirmed)

### 🔶 XSS — `include/addons/pro-addons.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_google_analytics)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/addons/pro-addons.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_facebook_pixel)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/addons/pro-addons.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_facebook_pixel)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_custom_css)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:298` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_custom_js)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_custom_script)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:510` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_dashboard_admin_bar_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:515` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_dashboard_admin_bar_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:530` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_dashboard_accent)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/plugin-functions.php:533` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_dashboard_accent)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_background_image)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_background_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_font_family)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_overlay_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_overlay_opacity)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_construction_logo_padding_bottom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_button_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_button_radius)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_button_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_title_padding_bottom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_button_text_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:75` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_social_padding)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_login_logo_width)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_tracking_google_analytics)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_login_logo)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:120` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_body)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:151` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_social_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_facebook)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_instagram)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:177` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_twitter)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_linkedin)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `include/templates/ucd-landing-page.php:195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ucd_under_construction_youtube)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ulimate-client-dash
Version:         4.7.1
Finding:         xss via echo
Status:          axis_review
Candidates:      36  FalsePositives(x-verified): 0
Root Cause:      _gaq.push(['_setAccount', '<?php echo $propertyID; ?>']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
