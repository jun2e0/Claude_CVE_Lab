# Vulnerability Scan Report — `cf7-grid-layout` v4.17.0

- Generated: 2026-07-24 04:21:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ebdb9aa2d0dfa0b88550fb1201ed01f95610f37249e2455e882a1ab9c28a2ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
+++ b/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
@@ -140 +140 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $uri, home_url() ) )
                 \header('Location: /' . \ltrim($uri, '/'));
```

### 🟠 HEADER_INJECTION — `assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
+++ b/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
@@ -140 +140 @@
+                // FIX: strip CR/LF and sanitize before header( $uri )
                 \header('Location: /' . \ltrim($uri, '/'));
```

### 🟠 OPEN_REDIRECT — `assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
+++ b/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
@@ -142 +142 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $uri, home_url() ) )
                 \header('Location: ' . $uri);
```

### 🟠 HEADER_INJECTION — `assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
+++ b/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/Bootup.php
@@ -142 +142 @@
+                // FIX: strip CR/LF and sanitize before header( $uri )
                 \header('Location: ' . $uri);
```

### 🟢 LFI — `assets/simple-html-dom/symfony/polyfill-iconv/Iconv.php:736` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/symfony/polyfill-iconv/Iconv.php
+++ b/assets/simple-html-dom/symfony/polyfill-iconv/Iconv.php
@@ -736 +736 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return require $file;
```

### 🟢 LFI — `assets/simple-html-dom/symfony/polyfill-intl-normalizer/Normalizer.php:300` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/symfony/polyfill-intl-normalizer/Normalizer.php
+++ b/assets/simple-html-dom/symfony/polyfill-intl-normalizer/Normalizer.php
@@ -300 +300 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return require $file;
```

### 🟢 LFI — `assets/simple-html-dom/symfony/polyfill-mbstring/Mbstring.php:819` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/symfony/polyfill-mbstring/Mbstring.php
+++ b/assets/simple-html-dom/symfony/polyfill-mbstring/Mbstring.php
@@ -819 +819 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return require $file;
```

### 🟢 LFI — `assets/simple-html-dom/voku/portable-ascii/src/voku/helper/ASCII.php:1294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-ascii/src/voku/helper/ASCII.php
+++ b/assets/simple-html-dom/voku/portable-ascii/src/voku/helper/ASCII.php
@@ -1294 +1294 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return include __DIR__ . '/data/' . $file . '.php';
```

### 🟢 LFI — `assets/simple-html-dom/voku/portable-utf8/src/voku/helper/UTF8.php:14237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/UTF8.php
+++ b/assets/simple-html-dom/voku/portable-utf8/src/voku/helper/UTF8.php
@@ -14237 +14237 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return include __DIR__ . '/data/' . $file . '.php';
```

### 🟢 XSS — `includes/wordpress-gurus-debug-api.php:31` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wordpress-gurus-debug-api.php
+++ b/includes/wordpress-gurus-debug-api.php
@@ -31 +31 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 $msg.=$prefix.print_r($message, true);
```

### ⚪ XSS — `admin/partials/cf7-redirect-metabox-display.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-redirect-metabox-display.php
+++ b/admin/partials/cf7-redirect-metabox-display.php
@@ -52 +52 @@
+      // FIX: esc_html( $_GET['cf7sg'] )   /* or esc_attr / wp_kses_post depending on context */
       <?= __('If you need access to the submitted data on the redirected page, then check this option.  It will cache the submitted form fields and files as a <a href="https://developer.wordpress.org/apis/handbook/transients/">transient</a>, allowing you to retrieve it on the redirected page with the following id:', 'cf7-grid-layout');?><code>'_cf7sg_'.$_GET['cf7sg']</code>
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `admin/class-cf7-grid-layout-admin.php:1107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf7-grid-layout-admin.php
+++ b/admin/class-cf7-grid-layout-admin.php
@@ -1107 +1107 @@
+      // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
       file_put_contents( "$path/js/{$cf7_key}.js", stripslashes($_POST['cf7sg_js_file']) );
```

### ⚫ PATH_TRAVERSAL — `admin/class-cf7-grid-layout-admin.php:1121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf7-grid-layout-admin.php
+++ b/admin/class-cf7-grid-layout-admin.php
@@ -1121 +1121 @@
+      // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
       file_put_contents( $path."/css/{$cf7_key}.css", stripslashes($_POST['cf7sg_css_file']));
```

### ⚫ OPEN_REDIRECT — `admin/class-cf7-grid-layout-admin.php:1697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf7-grid-layout-admin.php
+++ b/admin/class-cf7-grid-layout-admin.php
@@ -1697 +1697 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
         wp_redirect( admin_url( $url ));
```

### ⚫ XSS — `admin/partials/cf7-admin-editor-display.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-admin-editor-display.php
+++ b/admin/partials/cf7-admin-editor-display.php
@@ -29 +29 @@
+  // FIX: esc_html( $_GET['active-tab'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" id="active-tab" name="active-tab" value="<?php echo isset( $_GET['active-tab'] ) ? (int) $_GET['active-tab'] : '0'; ?>" />
```

### ⚫ HEADER_INJECTION — `public/class-cf7-grid-layout-public.php:2187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-cf7-grid-layout-public.php
+++ b/public/class-cf7-grid-layout-public.php
@@ -2187 +2187 @@
+			// FIX: strip CR/LF and sanitize before header( $_POST['_wpcf7_key'] )
 			setcookie( '_cf7sg_' . sanitize_text_field( $_POST['_wpcf7_key'] ), json_encode( $prefill ), 0, '/' );
```

---

```
======================================
Round Summary

Target:          cf7-grid-layout
Version:         4.17.0
Finding:         open_redirect via header_location
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 5
Root Cause:      \header('Location: /' . \ltrim($uri, '/'));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
