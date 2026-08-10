# Vulnerability Scan Report — `travel-booking-toolkit` v1.2.7

- Generated: 2026-08-10 04:00:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e6392bc6820b4f02f860efa35085c2ff761143ffb0a8e904d9b3a34d93b24000`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |

## Findings (candidates / confirmed)

### 🔶 XSS — `public/sections/activities.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=category-image-id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/sections/deals.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wp_travel_engine_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/sections/destination.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=category-image-id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/sections/featured-trip.php:181` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wp_travel_engine_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/sections/popular.php:170` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wp_travel_engine_setting)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          travel-booking-toolkit
Version:         1.2.7
Finding:         xss via echo
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo wp_get_attachment_image( $act_img_id, $activities_image_size, false,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
