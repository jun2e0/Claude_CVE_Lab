# Vulnerability Scan Report — `add-expires-headers` v3.3.0

- Generated: 2026-08-18 00:25:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7db662f564bb7fcdd921c755a0da32bbad4c765975a4e8b1ccfa4aef4c9750a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `libs/matthiasmullie/minify/bin/minifycss:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/matthiasmullie/minify/bin/minifycss
+++ b/libs/matthiasmullie/minify/bin/minifycss
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟡 XSS — `libs/matthiasmullie/minify/bin/minifyjs:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/matthiasmullie/minify/bin/minifyjs
+++ b/libs/matthiasmullie/minify/bin/minifyjs
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🔵 OPTIONS_WRITE — `inc/view/cache.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/view/cache.php
+++ b/inc/view/cache.php
@@ -39 +39 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('aeh_expires_headers_settings', $aeh_expires_headers_settings);
```

### 🔵 XSS — `inc/view/cache.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/view/cache.php
+++ b/inc/view/cache.php
@@ -155 +155 @@
+                                                    // FIX: esc_html( $aeh_expires_headers_settings['expires_days'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     echo $aeh_expires_headers_settings['expires_days'][$key];
```

### 🔵 OPTIONS_WRITE — `inc/view/minify.php:27` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/view/minify.php
+++ b/inc/view/minify.php
@@ -27 +27 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('aeh_expires_headers_minify_settings', $aeh_expires_headers_minify_settings);
```

### 🔵 XSS — `inc/view/minify.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/view/minify.php
+++ b/inc/view/minify.php
@@ -98 +98 @@
+                                                                                                                                                                          // FIX: esc_html( $aeh_expires_headers_minify_settings['escape_minify'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                                                                           echo $aeh_expires_headers_minify_settings['escape_minify'];
```

### 🔶 XSS — `inc/view/cache.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=aeh_expires_headers_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/view/minify.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=aeh_expires_headers_minify_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          add-expires-headers
Version:         3.3.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      echo $minifier->minify();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
