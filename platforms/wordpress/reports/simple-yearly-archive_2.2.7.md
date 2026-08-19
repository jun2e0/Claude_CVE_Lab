# Vulnerability Scan Report — `simple-yearly-archive` v2.2.7

- Generated: 2026-08-19 12:06:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39974dd2bf1a41439edb8851139e377bb6d5938c4af8e573da8dc3fd87a0a7ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 14 |
| 🔵 inconclusive_authgated | 19 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:13` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -13 +13 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_dateformat", sanitize_text_field(wp_unslash($_POST['sya_dateformat'])));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:14` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -14 +14 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_datetitleseperator", sanitize_text_field(wp_unslash($_POST['sya_datetitleseperator'])));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:15` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -15 +15 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_linkyears", (bool)!empty($_POST['sya_linkyears']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:16` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -16 +16 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_collapseyears", (bool)!empty($_POST['sya_collapseyears']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -17 +17 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_postcount", (bool)!empty($_POST['sya_postcount']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:18` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -18 +18 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_commentcount", (bool)!empty($_POST['sya_commentcount']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:19` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -19 +19 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_linktoauthor", (bool)!empty($_POST['sya_linktoauthor']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -20 +20 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_reverseorder", (bool)!empty($_POST['sya_reverseorder']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -21 +21 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_prepend", (string)$_POST['sya_prepend']);
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:22` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -22 +22 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_append", (string)$_POST['sya_append']);
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:23` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -23 +23 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_excerpt", (bool)!empty($_POST['sya_excerpt']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -24 +24 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_excerpt_indent", absint($_POST['sya_excerpt_indent']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -25 +25 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_excerpt_maxchars", absint($_POST['sya_excerpt_maxchars']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -26 +26 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_show_categories", (bool)!empty($_POST['sya_show_categories']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:27` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -27 +27 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_show_tags", (bool)!empty($_POST['sya_show_tags']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -28 +28 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_showauthor", (bool)!empty($_POST['sya_showauthor']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -29 +29 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_showyearoverview", (bool)!empty($_POST['sya_showyearoverview']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -32 +32 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_showpostthumbnail", (bool)!empty($_POST['sya_showpostthumbnail']));
```

### 🔵 OPTIONS_WRITE — `admin/views/admin.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin.php
+++ b/admin/views/admin.php
@@ -33 +33 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	@update_option("sya_postthumbnail_size", sanitize_text_field(wp_unslash($_POST['sya_postthumbnail_size'])));
```

### 🔶 XSS — `admin/views/admin.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_linkyears)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_collapseyears)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:108` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_showyearoverview)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_postcount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_commentcount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:132` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_show_categories)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:140` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_show_tags)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:148` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_showauthor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_excerpt)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:180` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_showpostthumbnail)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_showpostthumbnail)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_postthumbnail_size)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_linktoauthor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/admin.php:222` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=sya_reverseorder)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-yearly-archive
Version:         2.2.7
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      33  FalsePositives(x-verified): 0
Root Cause:      @update_option("sya_dateformat", sanitize_text_field(wp_unslash($_POST['sya_date
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
