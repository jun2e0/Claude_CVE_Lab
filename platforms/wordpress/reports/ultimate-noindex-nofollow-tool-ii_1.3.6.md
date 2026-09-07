# Vulnerability Scan Report — `ultimate-noindex-nofollow-tool-ii` v1.3.6

- Generated: 2026-09-07 12:24:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7a16899a132515138dd1439aa1dda33bf3e097106bbe4eba02da5ffc5747be4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 16 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -161 +161 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_date', $noindex_date);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -164 +164 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_paged', $noindex_paged);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -167 +167 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_search', $noindex_search);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -170 +170 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_cat', $noindex_cat);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -173 +173 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_tags', $noindex_tags);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -176 +176 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_auth', $noindex_auth);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -179 +179 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_login', $noindex_login);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -182 +182 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_pages', $noindex_pages);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -185 +185 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_admin', $noindex_admin);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -188 +188 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_nofollow_archives', $nofollow_archives);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:191` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -191 +191 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_nofollow_cats', $nofollow_cats);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -194 +194 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_nofollow_pages', $nofollow_pages);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:197` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -197 +197 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_nofollow_register', $nofollow_register);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -200 +200 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_nofollow_login', $nofollow_login);
```

### 🔵 OPTIONS_WRITE — `ultimate-noindex.php:208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -208 +208 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('unn_noindex_date', $noindex_date);
```

### 🔵 XSS — `ultimate-noindex.php:239` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -239 +239 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="unn_admin_form" method="post" action="<?php echo str_replace( '%7E', '~', $_SERVER['REQUEST_URI']); ?>">
```

## Cross-verified false positives

### ⚫ XSS — `ultimate-noindex.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -248 +248 @@
+                        // FIX: esc_html( $noindex_pages )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea name="unn_noindex_pages"><?php echo esc_textarea($noindex_pages); ?></textarea>
```

### ⚫ XSS — `ultimate-noindex.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ultimate-noindex.php
+++ b/ultimate-noindex.php
@@ -326 +326 @@
+                        // FIX: esc_html( $nofollow_pages )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea name="unn_nofollow_pages"><?php echo esc_textarea($nofollow_pages); ?></textarea>
```

---

```
======================================
Round Summary

Target:          ultimate-noindex-nofollow-tool-ii
Version:         1.3.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      16  FalsePositives(x-verified): 2
Root Cause:      update_option('unn_noindex_date', $noindex_date);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
