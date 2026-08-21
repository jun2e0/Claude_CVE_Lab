# Vulnerability Scan Report — `crowdsec` v2.13.1

- Generated: 2026-08-21 00:44:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ec62ed8b645ec629de428fa6f17c8ecd0465808b23781f1420123ab7852f843`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 9 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/templates/settings.php:87` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/templates/settings.php
+++ b/inc/templates/settings.php
@@ -87 +87 @@
+// FIX: esc_html( $_SERVER['REMOTE_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="crowdsec_test_connection_ip" value="<?php echo $_SERVER['REMOTE_ADDR'];?>"/>
```

### 🟡 XSS — `inc/templates/settings.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/templates/settings.php
+++ b/inc/templates/settings.php
@@ -96 +96 @@
+// FIX: esc_html( $_SERVER['REMOTE_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="crowdsec_test_geolocation_ip" value="<?php echo $_SERVER['REMOTE_ADDR'];?>"/>
```

### 🔵 OPTIONS_WRITE — `inc/Admin/advanced-settings.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/advanced-settings.php
+++ b/inc/Admin/advanced-settings.php
@@ -61 +61 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_site_option( $option, sanitize_text_field($_POST[ $option ]) );
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:350` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -350 +350 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:359` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -359 +359 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:368` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -368 +368 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:377` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -377 +377 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:387` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -387 +387 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 HEADER_INJECTION — `inc/Admin/init.php:398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -398 +398 @@
+        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### 🔵 OPTIONS_WRITE — `inc/Admin/settings.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/settings.php
+++ b/inc/Admin/settings.php
@@ -38 +38 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_site_option( $option, sanitize_text_field($_POST[ $option ]) );
```

### 🔵 OPTIONS_WRITE — `inc/Admin/theme.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/theme.php
+++ b/inc/Admin/theme.php
@@ -47 +47 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_site_option( $option, sanitize_text_field(stripslashes_deep($_POST[ $option ])) );
```

## Cross-verified false positives

### ⚫ LFI — `inc/Bouncer.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/inc/Bouncer.php
+++ b/inc/Bouncer.php
@@ -132 +132 @@
+        // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
         return $this->buildRequestRawBody(fopen('php://input', 'rb'));
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -350 +350 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -359 +359 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -368 +368 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -377 +377 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -387 +387 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

### ⚫ OPEN_REDIRECT — `inc/Admin/init.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/init.php
+++ b/inc/Admin/init.php
@@ -398 +398 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
         header("Location: {$_SERVER['HTTP_REFERER']}");
```

---

```
======================================
Round Summary

Target:          crowdsec
Version:         2.13.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 7
Root Cause:      <input type="text" name="crowdsec_test_connection_ip" value="<?php echo $_SERVER
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
