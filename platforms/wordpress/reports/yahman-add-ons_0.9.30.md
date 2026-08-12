# Vulnerability Scan Report — `yahman-add-ons` v0.9.30

- Generated: 2026-08-12 08:18:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `531bf20546372e663bf150d024be99c0421d358e505edabe7555c459e8ec5d3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/admin_menu.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin_menu.php
+++ b/inc/admin_menu.php
@@ -164 +164 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option('yahman_addons', $sanitize_option );
```

### 🔶 XSS — `inc/widget/widget-postlist-popular_posts.php:176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=transient_name)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/widget/widget-postlist-recent_thum.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=transient_name)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/widget/widget-postlist-update.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=transient_name)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yahman-add-ons
Version:         0.9.30
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option('yahman_addons', $sanitize_option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
