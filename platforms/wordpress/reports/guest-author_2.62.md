# Vulnerability Scan Report — `guest-author` v2.62

- Generated: 2026-08-11 05:09:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a2fc5747d3499ff8a6e08bcb90c9da6200a217f44a3641d0c751f469e561d8a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/_guest-author-form.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=BS_guest_author_image_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/meta-box-content.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=BS_author_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/meta-box-content.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=BS_author_type)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          guest-author
Version:         2.62
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo wp_get_attachment_image( $image_id, 'medium', false, array( 'id' => 'BS-gue
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
