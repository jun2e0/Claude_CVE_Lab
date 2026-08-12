# Vulnerability Scan Report — `tutor-lms-elementor-addons` v4.0.1

- Generated: 2026-08-12 06:18:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b9a289776914bef4a63134753ee2567cf5c09b0006ef2f14d8b1a89a338ad7fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/course/enrollment-editor.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enable_tutor_native_login)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/course/enrollment.php:228` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enable_tutor_native_login)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/course/list/parts/meta.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enable_course_duration)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/course/purchase-editor.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enable_tutor_native_login)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/course/purchase.php:267` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=enable_tutor_native_login)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tutor-lms-elementor-addons
Version:         4.0.1
Finding:         xss via echo
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <div class="tutor-course-single-btn-group <?php echo is_user_logged_in() ? '' : 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
