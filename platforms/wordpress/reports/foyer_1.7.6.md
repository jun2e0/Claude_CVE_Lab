# Vulnerability Scan Report — `foyer` v1.7.6

- Generated: 2026-08-20 05:46:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f40f812324dd12e4d91233a6937293ab141ce24d47efd52a8fad36619d435c9b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 15 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/templates/slides/backgrounds/html5-video.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_html5_video_video_start)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/html5-video.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_html5_video_video_end)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/html5-video.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_html5_video_hold_slide)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/html5-video.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_html5_video_enable_sound)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/html5-video.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_html5_video_video_url)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/image.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_image_image)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/video.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_video_video_start)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/video.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_video_video_end)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/video.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_video_hold_slide)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/backgrounds/video.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_bg_video_enable_sound)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/text.php:19` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_text_pretitle)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/text.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_text_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/text.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_text_subtitle)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/slides/text.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=slide_text_content)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-foyer-admin-preview.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_orientation_choice is [NO-GUARD | HIGH] with guard=wp_ajax_foyer_preview_save_orientation_choice,wp_ajax_nopriv_foyer_preview_save_orientation_choice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          foyer
Version:         1.7.6
Finding:         xss via echo
Status:          axis_review
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      data-foyer-video-start="<?php echo $video_start; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
