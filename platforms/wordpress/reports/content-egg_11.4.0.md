# Vulnerability Scan Report — `content-egg` v11.4.0

- Generated: 2026-07-22 08:49:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `431e121da54a02a1818ca26eae01d76282f9fa92d9812d5756c5b6e4bae2c208`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 6 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `application/admin/AutoblogController.php:287` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/application/admin/AutoblogController.php
+++ b/application/admin/AutoblogController.php
@@ -287 +287 @@
+        // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
         $handle = fopen($_FILES['item']['tmp_name']['keywords_file'], "r");
```

### 🟠 XSS — `application/admin/views/product_index.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/product_index.php
+++ b/application/admin/views/product_index.php
@@ -63 +63 @@
+                // FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="stock_status" value="<?php echo \esc_attr(\sanitize_text_field(wp_unslash($_REQUEST['stock_status']))); ?>" />
```

### 🟡 SSRF — `application/ImageProxy.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/ImageProxy.php
+++ b/application/ImageProxy.php
@@ -132 +132 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_exec($ch);
```

### 🟡 XSS — `application/admin/AeConnectController.php:111` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/AeConnectController.php
+++ b/application/admin/AeConnectController.php
@@ -111 +111 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="notice notice-error is-dismissible"><p>'
```

### 🟡 DESERIALIZE — `application/admin/ToolsController.php:154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -154 +154 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 if (!$data = unserialize($result['meta_value']))
```

### 🟡 XSS — `application/admin/ToolsController.php:208` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -208 +208 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo join("\r\n", $results); // phpcs:ignore
```

### 🟡 XSS — `application/admin/views/autoblog_index.php:55` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/autoblog_index.php
+++ b/application/admin/views/autoblog_index.php
@@ -55 +55 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \wp_kses_post($message); ?>
```

### 🔵 HEADER_INJECTION — `application/admin/ToolsController.php:292` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -292 +292 @@
+        // FIX: strip CR/LF and sanitize before header( $json )
         header('Content-Length: ' . strlen($json));
```

### 🔵 XSS — `application/admin/ToolsController.php:295` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -295 +295 @@
+        // FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
         echo $json;
```

### 🔵 LFI — `application/admin/ToolsController.php:311` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -311 +311 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents($_FILES['settings_file']['tmp_name']);
```

### 🔵 HEADER_INJECTION — `application/admin/ToolsController.php:363` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -363 +363 @@
+        // FIX: strip CR/LF and sanitize before header( $json )
         header('Content-Length: ' . strlen($json));
```

### 🔵 XSS — `application/admin/ToolsController.php:366` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -366 +366 @@
+        // FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
         echo $json;
```

### 🔵 LFI — `application/admin/ToolsController.php:382` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/application/admin/ToolsController.php
+++ b/application/admin/ToolsController.php
@@ -382 +382 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents($_FILES['settings_file']['tmp_name']);
```

### ⚪ XSS — `application/admin/views/module_settings.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/module_settings.php
+++ b/application/admin/views/module_settings.php
@@ -21 +21 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=content-egg-modules" class="nav-tab<?php if (!empty($_GET['page']) && $_GET['page'] == 'content-egg-modules') echo ' nav-tab-active'; ?>">
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `application/admin/AutoblogController.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/AutoblogController.php
+++ b/application/admin/AutoblogController.php
@@ -210 +210 @@
+// FIX: json_decode($item[$key]) OR unserialize($item[$key], ['allowed_classes' => false])
 $item[$key] = unserialize($item[$key]);
```

### ⚫ DESERIALIZE — `application/admin/AutoblogController.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/AutoblogController.php
+++ b/application/admin/AutoblogController.php
@@ -230 +230 @@
+// FIX: json_decode($item['keywords']) OR unserialize($item['keywords'], ['allowed_classes' => false])
 $item['keywords'] = unserialize($item['keywords']);
```

### ⚫ DESERIALIZE — `application/admin/AutoblogController.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/admin/AutoblogController.php
+++ b/application/admin/AutoblogController.php
@@ -234 +234 @@
+// FIX: json_decode($item['autoupdate_modules']) OR unserialize($item['autoupdate_modules'], ['allowed_classes' => false])
 $item['autoupdate_modules'] = unserialize($item['autoupdate_modules']);
```

### ⚫ XSS — `application/admin/views/module_index.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/module_index.php
+++ b/application/admin/views/module_index.php
@@ -107 +107 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=content-egg-modules" class="nav-tab<?php if (!empty($_GET['page']) && sanitize_key(wp_unslash($_GET['page'])) == 'content-egg-modules') echo ' nav-tab-active'; ?>">
```

### ⚫ XSS — `application/admin/views/module_index.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/module_index.php
+++ b/application/admin/views/module_index.php
@@ -113 +113 @@
+                // FIX: esc_html( $c )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo \esc_attr($c->page_slug()); ?>" class="nav-tab<?php if (!empty($_GET['page']) && sanitize_key(wp_unslash($_GET['page'])) == $c->page_slug()) echo ' nav-tab-active'; ?>">
```

### ⚫ XSS — `application/admin/views/module_settings.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/admin/views/module_settings.php
+++ b/application/admin/views/module_settings.php
@@ -27 +27 @@
+                // FIX: esc_html( $c )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo \esc_attr($c->page_slug()); ?>" class="nav-tab<?php if (!empty($_GET['page']) && $_GET['page'] == $c->page_slug()) echo ' nav-tab-active'; ?>">
```

---

```
======================================
Round Summary

Target:          content-egg
Version:         11.4.0
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 6
Root Cause:      $handle = fopen($_FILES['item']['tmp_name']['keywords_file'], "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
