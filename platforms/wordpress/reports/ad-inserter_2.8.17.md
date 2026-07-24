# Vulnerability Scan Report — `ad-inserter` v2.8.17

- Generated: 2026-07-24 17:21:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b38d0319c4f8076c0e7cbee708bea9f1834389f70a22f2deb7b4c3a883fa015`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 14 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 19 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `ad-inserter.php:12640` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -12640 +12640 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie ($name, $value, $expire, $path . '; samesite=' . $samesite);
```

### 🟢 HEADER_INJECTION — `ad-inserter.php:12644` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -12644 +12644 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie ($name, $value, [
```

### 🟢 XSS — `includes/editor.php:182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $block/$client_code/$process_php)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/editor.php
+++ b/includes/editor.php
@@ -182 +182 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 tmce_setContent (b64d ("<?php echo base64_encode ($code); ?>"));
```

### 🟢 XSS — `includes/editor.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $block/$client_code/$process_php)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/editor.php
+++ b/includes/editor.php
@@ -192 +192 @@
+// FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
 window.opener.set_editor_text (<?php echo $block; ?>, tmce_getContent ())
```

### 🟢 XSS — `includes/placeholders.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -129 +129 @@
+// FIX: esc_html( $initial_placeholder_size )   /* or esc_attr / wp_kses_post depending on context */
 var placeholder_size = '<?php echo $initial_placeholder_size; ?>';
```

### 🟢 XSS — `includes/placeholders.php:357` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -357 +357 @@
+// FIX: esc_html( $initial_placeholder_size )   /* or esc_attr / wp_kses_post depending on context */
 <h1 style="margin: 0;"><?php _e ('Placeholder', 'ad-inserter'); ?> <span id="placeholder-name"><?php echo $initial_placeholder_size; ?></span></h1>
```

### 🟢 XSS — `includes/placeholders.php:368` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -368 +368 @@
+// FIX: esc_html( $index )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $index; ?>" <?php echo $index == $placeholder_selection ? AD_SELECT_SELECTED : AD_EMPTY_VALUE; ?>><?php echo $standard_placeholder; ?></option>
```

### 🟢 XSS — `includes/placeholders.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -376 +376 @@
+// FIX: esc_html( $placeholder_selection )   /* or esc_attr / wp_kses_post depending on context */
 <div class="custom-placeholder-parameters custom-parameters-right" style="<?php echo $placeholder_selection == 0 ? '' : 'display: none;'; ?>">
```

### 🟢 XSS — `includes/placeholders.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -384 +384 @@
+// FIX: esc_html( $initial_placeholder_height )   /* or esc_attr / wp_kses_post depending on context */
 <input id="height" type="text" value="<?php echo $initial_placeholder_height; ?>" size="4" maxlength="4" tabindex="3" />
```

### 🟢 XSS — `includes/placeholders.php:389` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -389 +389 @@
+// FIX: esc_html( $initial_placeholder_width )   /* or esc_attr / wp_kses_post depending on context */
 <input id="width" type="text" value="<?php echo $initial_placeholder_width; ?>" size="4" maxlength="4" tabindex="2" />
```

### 🟢 XSS — `includes/placeholders.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -395 +395 @@
+// FIX: esc_html( $placeholder_selection )   /* or esc_attr / wp_kses_post depending on context */
 <div class="custom-placeholder-parameters" style="margin: 10px 0;<?php echo $placeholder_selection == 0 ? '' : ' display: none;'; ?>">
```

### 🟢 XSS — `includes/placeholders.php:403` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -403 +403 @@
+// FIX: esc_html( $initial_placeholder_text_color )   /* or esc_attr / wp_kses_post depending on context */
 <input id="text-color" type="text" value="<?php echo $initial_placeholder_text_color; ?>" size="7" maxlength="7" tabindex="6" />
```

### 🟢 XSS — `includes/placeholders.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $placeholder_url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/placeholders.php
+++ b/includes/placeholders.php
@@ -414 +414 @@
+// FIX: esc_html( $initial_placeholder_url )   /* or esc_attr / wp_kses_post depending on context */
 <img id="placeholder" src="<?php echo $initial_placeholder_url; ?>" />
```

### 🟢 XSS — `settings.php:6763` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $block_class/$block_class_name/$block_name_class/$block_number_class/$inline_styles)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -6763 +6763 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 echo "&lt;div$class$style&gt;";
```

### 🔵 XSS — `ad-inserter.php:3571` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -3571 +3571 @@
+          // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
           echo $message, ' ';
```

### ⚪ RCE — `ad-inserter.php:2805` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -2805 +2805 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $js ) + allowlist
         $js = str_replace ($match [0][$index], call_user_func ($function), $js);
```

### ⚪ RCE — `ad-inserter.php:2813` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -2813 +2813 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $js ) + allowlist
         $js = str_replace ($match [0][$index], html_entity_decode (call_user_func ($function)), $js);
```

### ⚪ RCE — `ad-inserter.php:2821` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -2821 +2821 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $js ) + allowlist
         $js = str_replace ($match [0][$index], call_user_func ($function) ? 1 : 0, $js);
```

### ⚪ RCE — `ad-inserter.php:2829` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -2829 +2829 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $js ) + allowlist
         $js = str_replace ($match [0][$index], call_user_func ($function, true), $js);
```

### ⚪ XSS — `ad-inserter.php:4965` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -4965 +4965 @@
+  // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
   echo 'REFERRER:                ', isset ($_SERVER['HTTP_REFERER']) ? strtolower (parse_url ($_SERVER['HTTP_REFERER'], PHP_URL_HOST)) . ' ('. remove_debug_parameters_from_url ($_SERVER['HTTP_REFERER']).')' : "", "\n";
```

### ⚪ XSS — `ad-inserter.php:5074` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5074 +5074 @@
+  // FIX: esc_html( $_GET [AI_URL_DEBUG_NO_JQUERY] )   /* or esc_attr / wp_kses_post depending on context */
   echo 'DON\'T USE jQuery CODE:   ', defined ('AI_NO_JQUERY') ? 'PHP CONSTANT' : (isset ($_GET [AI_URL_DEBUG_NO_JQUERY]) && !empty ($_GET [AI_URL_DEBUG_NO_JQUERY]) ? 'URL PARAMETER' : 'NOT SET'), "\n";
```

### ⚪ XSS — `ad-inserter.php:5135` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5135 +5135 @@
+    // FIX: esc_html( $_SERVER ['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
     echo 'USER AGENT:              ', $_SERVER ['HTTP_USER_AGENT'], "\n";
```

### ⚪ XSS — `ad-inserter.php:5139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5139 +5139 @@
+    // FIX: esc_html( $_SERVER ['HTTP_ACCEPT_LANGUAGE'] )   /* or esc_attr / wp_kses_post depending on context */
     echo 'LANGUAGE:                ', $_SERVER ['HTTP_ACCEPT_LANGUAGE'], "\n";
```

### ⚪ XSS — `ad-inserter.php:5323` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5323 +5323 @@
+    // FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
     echo $settings, "\n";
```

### ⚪ XSS — `ad-inserter.php:5495` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5495 +5495 @@
+    // FIX: esc_html( $_SERVER ['HTTP_CF_CONNECTING_IP'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_CF_CONNECTING_IP:   ", isset ($_SERVER ['HTTP_CF_CONNECTING_IP']) ? strip_tags ($_SERVER ['HTTP_CF_CONNECTING_IP']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5496` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5496 +5496 @@
+    // FIX: esc_html( $_SERVER ['HTTP_CLIENT_IP'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_CLIENT_IP:          ", isset ($_SERVER ['HTTP_CLIENT_IP']) ? strip_tags ($_SERVER ['HTTP_CLIENT_IP']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5497` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5497 +5497 @@
+    // FIX: esc_html( $_SERVER ['HTTP_INCAP_CLIENT_IP'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_INCAP_CLIENT_IP:    ", isset ($_SERVER ['HTTP_INCAP_CLIENT_IP']) ? strip_tags ($_SERVER ['HTTP_INCAP_CLIENT_IP']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5498` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5498 +5498 @@
+    // FIX: esc_html( $_SERVER ['HTTP_X_FORWARDED_FOR'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_X_FORWARDED_FOR:    ", isset ($_SERVER ['HTTP_X_FORWARDED_FOR']) ? strip_tags ($_SERVER ['HTTP_X_FORWARDED_FOR']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5499` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5499 +5499 @@
+    // FIX: esc_html( $_SERVER ['HTTP_X_FORWARDED'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_X_FORWARDED:        ", isset ($_SERVER ['HTTP_X_FORWARDED']) ? strip_tags ($_SERVER ['HTTP_X_FORWARDED']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5500` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5500 +5500 @@
+    // FIX: esc_html( $_SERVER ['HTTP_X_CLUSTER_CLIENT_IP'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_X_CLUSTER_CLIENT_IP:", isset ($_SERVER ['HTTP_X_CLUSTER_CLIENT_IP']) ? strip_tags ($_SERVER ['HTTP_X_CLUSTER_CLIENT_IP']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5501` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5501 +5501 @@
+    // FIX: esc_html( $_SERVER ['HTTP_FORWARDED_FOR'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_FORWARDED_FOR:      ", isset ($_SERVER ['HTTP_FORWARDED_FOR']) ? strip_tags ($_SERVER ['HTTP_FORWARDED_FOR']) : '', "\n";
```

### ⚪ XSS — `ad-inserter.php:5502` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -5502 +5502 @@
+    // FIX: esc_html( $_SERVER ['HTTP_FORWARDED'] )   /* or esc_attr / wp_kses_post depending on context */
     echo "HTTP_FORWARDED:          ", isset ($_SERVER ['HTTP_FORWARDED']) ? strip_tags ($_SERVER ['HTTP_FORWARDED']) : '', "\n";
```

### ⚪ XSS — `settings.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -208 +208 @@
+        // FIX: esc_html( $block_exceptions [$_POST [AI_FORM_CLEAR_EXCEPTIONS] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-warning is-dismissible" style="margin: 5px 15px 2px 0px;"><p>' . sprintf (__('Warning: only exceptions for %d posts cleared, %d posts still have exceptions', 'ad-inserter'), AI_LIST_EXCEPTIONS_LIMIT, count ($block_exceptions [$_POST [AI_FORM_CLEAR_EXCEPTIONS]])) . '</p></div>';
```

### ⚪ XSS — `settings.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -263 +263 @@
+// FIX: esc_html( $syntax_highlighter_theme )   /* or esc_attr / wp_kses_post depending on context */
 <div id="ai-data" style="display: none;" version="<?php echo AD_INSERTER_VERSION; ?>" theme="<?php echo $syntax_highlighter_theme; ?>" tab-setup-delay="<?php echo get_tab_setup_delay (); ?>" safe-mode="<?php echo defined ('AI_SAFE_MODE') || isset ($_GET ['ai-safe-mode']) ? '1' : '0'; ?>" js_debugging="<?php echo $ai_wp_data [AI_BACKEND_JS_DEBUGGING] ? '1' : '0'; ?>"></div>
```

## Cross-verified false positives

### ⚫ SSRF — `ad-inserter.php:7453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7453 +7453 @@
+      // FIX: wp_http_validate_url( $response ) + host allowlist before the request
       $response = wp_remote_post ($url, array ('body' => $request));
```

### ⚫ XSS — `ad-inserter.php:7407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7407 +7407 @@
+    // FIX: esc_html( $code_generator )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode ($code_generator->generate ($_POST));
```

### ⚫ XSS — `ad-inserter.php:7413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7413 +7413 @@
+    // FIX: esc_html( $code_generator )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode ($code_generator->import (base64_decode ($_POST ["import-code"])));
```

### ⚫ XSS — `ad-inserter.php:7419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7419 +7419 @@
+    // FIX: esc_html( $code_generator )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode ($code_generator->import_rotation (base64_decode ($_POST ["import-rotation-code"])));
```

### ⚫ XSS — `ad-inserter.php:7425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7425 +7425 @@
+    // FIX: esc_html( $code_generator )   /* or esc_attr / wp_kses_post depending on context */
     echo json_encode ($code_generator->generate_rotation (json_decode (base64_decode ($_POST ['generate-rotation-code']), true)));
```

### ⚫ XSS — `ad-inserter.php:7476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ad-inserter.php
+++ b/ad-inserter.php
@@ -7476 +7476 @@
+    // FIX: esc_html( $_POST ["notice-check"] )   /* or esc_attr / wp_kses_post depending on context */
     echo esc_html ($_POST ["notice-check"]);
```

### ⚫ XSS — `includes/dst/dst.php:1547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/dst/dst.php
+++ b/includes/dst/dst.php
@@ -1547 +1547 @@
+      // FIX: esc_html( $_POST ["notice-check"] )   /* or esc_attr / wp_kses_post depending on context */
       echo sanitize_text_field ($_POST ["notice-check"]);
```

### ⚫ XSS — `includes/dst/dst.php:1563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/dst/dst.php
+++ b/includes/dst/dst.php
@@ -1563 +1563 @@
+      // FIX: esc_html( $_POST ["test"] )   /* or esc_attr / wp_kses_post depending on context */
       echo sanitize_text_field ($_POST ["test"]);
```

### ⚫ XSS — `settings.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -285 +285 @@
+// FIX: esc_html( $save_url )   /* or esc_attr / wp_kses_post depending on context */
 <form id="ai-form" class="no-select ai-rounded<?php echo function_exists ('ai_settings_flags') ? ai_settings_flags () : ''; ?>" style="float: left;" action="<?php echo esc_attr ($save_url); ?>" method="post" name="ai_form" start="<?php echo $start; ?>" end="<?php echo $end; ?>" gmt="<?php echo get_option ('gmt_offset') * 3600 * 1000; ?>" ai-settings="<?php echo base64_encode (admin_url ($settings_page.$url_parameters)); ?>" ai-value="<?php echo base64_encode (wp_create_nonce ("adinserter_data")); ?>">
```

---

```
======================================
Round Summary

Target:          ad-inserter
Version:         2.8.17
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      34  FalsePositives(x-verified): 9
Root Cause:      setcookie ($name, $value, $expire, $path . '; samesite=' . $samesite);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
