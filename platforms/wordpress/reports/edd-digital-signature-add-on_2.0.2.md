# Vulnerability Scan Report — `edd-digital-signature-add-on` v2.0.2

- Generated: 2026-08-23 04:46:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ad37ab281fd2596613b2a52f3b89d3478967ce1b0dab5c4eba40cf0823820f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `views/edd-esig-product-view.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ID)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/edd-esig-product-view.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ID)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          edd-digital-signature-add-on
Version:         2.0.2
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <option value="before_checkout" <?php if($esign_edd_sign_logic=="before_checkout
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
