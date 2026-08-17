# Vulnerability Scan Report — `w3dev-fancybox` v1.2.4

- Generated: 2026-08-17 04:02:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `228395974fc150ab2eacf3da197e00b2533a84a489b226ab5c16cd54b9d17dbe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 15 |

## Findings (candidates / confirmed)

### 🔶 XSS — `fancybox-3-for-wordpress.php:233` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:235` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:236` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:237` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:239` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:242` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:243` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:244` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:246` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:247` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:248` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `fancybox-3-for-wordpress.php:250` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=fb3fw)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          w3dev-fancybox
Version:         1.2.4
Finding:         xss via echo
Status:          axis_review
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      'loop': <?php echo $settings['loop']; ?>,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
