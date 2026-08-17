# Vulnerability Scan Report — `page-loading-effects` v3.0.0

- Generated: 2026-08-17 02:55:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `723c2287b3b42c650fee2e9a59ca36b8a4c13004a8f06cb24cae562b8c43eab4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/enqueue-scripts.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ple_option_2)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/enqueue-scripts.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ple_option_6)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/enqueue-scripts.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ple_option_6)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/enqueue-scripts.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ple_option_7)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/enqueue-scripts.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ple_option_3)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/add-menu-options.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/add-menu-options.php
+++ b/includes/admin/add-menu-options.php
@@ -74 +74 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form method="post" action="<?php echo esc_attr($_SERVER["REQUEST_URI"]); ?>">
```

---

```
======================================
Round Summary

Target:          page-loading-effects
Version:         3.0.0
Finding:         xss via echo
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      plePreloader.speed = "<?php echo str_replace(array('ms','MS',' '), '', get_optio
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
