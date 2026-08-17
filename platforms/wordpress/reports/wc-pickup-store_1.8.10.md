# Vulnerability Scan Report — `wc-pickup-store` v1.8.10

- Generated: 2026-08-17 05:24:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `74c357a5d242aad4f419d7eb61f9d4e5acd3a6298454f3e79939490a720d5b72`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/archive-store.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=description)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/single-store.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=city)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/single-store.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=address)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/single-store.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=description)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-pickup-store
Version:         1.8.10
Finding:         xss via echo
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <?= apply_filters('the_content', $description) ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
