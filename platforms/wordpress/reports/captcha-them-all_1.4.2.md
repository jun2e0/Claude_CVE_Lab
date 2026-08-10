# Vulnerability Scan Report — `captcha-them-all` v1.4.2

- Generated: 2026-08-10 03:59:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `049a86f414138f545ad37c3fb01514eae7c054aee4b64545db1c55fedfe82559`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `captcha-them-all.php:698` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -698 +698 @@
+                                	// FIX: use an allowlist; validate_file($resp) and restrict to a known base dir
                                 	$resp = file_get_contents("https://www.google.com/recaptcha/api/siteverify?secret=".$opt_val['google']['grecaptcha-secret']."&response=".$_POST['g-recaptcha-response']."&remoteip=".$_SERVER['REMOTE_ADDR']);
```

### 🟡 XSS — `captcha-them-all.php:1054` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1054 +1054 @@
+// FIX: esc_html( $data_field_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="textbox" name="<?php echo $data_field_name; ?>[google][grecaptcha-sitekey]" id="grecaptcha-sitekey" value="<?php echo ISSET($opt_val['google']['grecaptcha-sitekey']) ? $opt_val['google']['grecaptcha-sitekey'] : ''; ?>" size="55">
```

### 🟡 XSS — `captcha-them-all.php:1064` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1064 +1064 @@
+// FIX: esc_html( $data_field_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="textbox" name="<?php echo $data_field_name; ?>[google][grecaptcha-secret]" id="grecaptcha-secret" value="<?php echo ISSET($opt_val['google']['grecaptcha-secret']) ? $opt_val['google']['grecaptcha-secret'] : ''; ?>" size="55">
```

### 🟡 XSS — `captcha-them-all.php:1128` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1128 +1128 @@
+// FIX: esc_html( $data_field_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="textbox" name="<?php echo $data_field_name; ?>[securImage][signature]" id="captchasNet-username" value="<?php echo ISSET($opt_val['securImage']['signature']) ? $opt_val['securImage']['signature'] : ''; ?>" size="55">
```

### 🟡 XSS — `captcha-them-all.php:1148` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1148 +1148 @@
+// FIX: esc_html( $opt_val['securImage'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" value="<?php echo ISSET($opt_val['securImage']['signatureColour']) ? $opt_val['securImage']['signatureColour'] : '#000000'; ?>" name="<?php echo $data_field_name; ?>[securImage][signatureColour]" class="my-color-picker" data-default-color="#000000" />
```

### 🟡 XSS — `captcha-them-all.php:1156` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1156 +1156 @@
+// FIX: esc_html( $opt_val['securImage'] )   /* or esc_attr / wp_kses_post depending on context */
 Lowest(0)<input type="range" min="0" max="10" step="1" value="<?php echo ISSET($opt_val['securImage']['distortion']) ? $opt_val['securImage']['distortion'] : 5; ?>" name="<?php echo $data_field_name; ?>[securImage][distortion]" onchange="rangevalue.value=value" />Highest(10)
```

### 🟡 XSS — `captcha-them-all.php:1172` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1172 +1172 @@
+// FIX: esc_html( $data_field_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="textbox" name="<?php echo $data_field_name; ?>[captchasNet][username]" id="captchasNet-username" value="<?php echo ISSET($opt_val['captchasNet']['username']) ? $opt_val['captchasNet']['username'] : ''; ?>" size="55">
```

### 🟡 XSS — `captcha-them-all.php:1182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1182 +1182 @@
+// FIX: esc_html( $data_field_name )   /* or esc_attr / wp_kses_post depending on context */
 <input type="textbox" name="<?php echo $data_field_name; ?>[captchasNet][secret]" id="grecaptcha-secret" value="<?php echo ISSET($opt_val['captchasNet']['secret']) ? $opt_val['captchasNet']['secret'] : ''; ?>" size="55">
```

### 🟡 XSS — `captcha-them-all.php:1192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/captcha-them-all.php
+++ b/captcha-them-all.php
@@ -1192 +1192 @@
+// FIX: esc_html( $opt_val['captchasNet'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" value="<?php echo ISSET($opt_val['captchasNet']['colour']) ? $opt_val['captchasNet']['colour'] : '#000000'; ?>" name="<?php echo $data_field_name; ?>[captchasNet][colour]" class="my-color-picker" data-default-color="#000000" />
```

### 🟡 XSS — `securimage/securimage.php:1630` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/securimage/securimage.php
+++ b/securimage/securimage.php
@@ -1630 +1630 @@
+// FIX: esc_html( $audio )   /* or esc_attr / wp_kses_post depending on context */
 echo $audio;
```

### 🟢 HEADER_INJECTION — `securimage/securimage.php:1551` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/securimage/securimage.php
+++ b/securimage/securimage.php
@@ -1551 +1551 @@
+// FIX: strip CR/LF and sanitize before header( $uniq )
 header("Content-Disposition: attachment; filename=\"securimage_audio-{$uniq}.{$ext}\"");
```

### 🔶 FILE_UPLOAD — `securimage/securimage.php:1499` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in outputAudioFile (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `securimage/example_form.ajax.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/securimage/example_form.ajax.php
+++ b/securimage/example_form.ajax.php
@@ -90 +90 @@
+            // FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
             url: '<?php echo htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES) ?>',
```

### ⚫ XSS — `securimage/example_form.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/securimage/example_form.php
+++ b/securimage/example_form.php
@@ -55 +55 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" action="<?php echo htmlspecialchars($_SERVER['REQUEST_URI'] . $_SERVER['QUERY_STRING']) ?>" id="contact_form">
```

---

```
======================================
Round Summary

Target:          captcha-them-all
Version:         1.4.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 2
Root Cause:      $resp = file_get_contents("https://www.google.com/recaptcha/api/siteverify?secre
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
