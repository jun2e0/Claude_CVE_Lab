# Vulnerability Scan Report — `fluent-security` v2.1.2

- Generated: 2026-07-22 09:38:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1d2315f20da9b6e140bd20815cbe6cc253f2a63257b75a11f8a2b1dbe073437`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app/Hooks/Handlers/LoginCustomizerHandler.php:203` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/LoginCustomizerHandler.php
+++ b/app/Hooks/Handlers/LoginCustomizerHandler.php
@@ -203 +203 @@
+                // FIX: esc_html( $agreeTerms )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="checkbox" <?php echo $agreeTerms ? 'checked' : ''; ?> name="agree_terms" id="agree_terms" value="agreed" size="50" required="required"/>
```

### 🟠 XSS — `app/Hooks/Handlers/TwoFaHandler.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/TwoFaHandler.php
+++ b/app/Hooks/Handlers/TwoFaHandler.php
@@ -51 +51 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo $this->get2FaFormHtml($_REQUEST); // PHPCS:Ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟠 FILE_UPLOAD — `app/Http/Controllers/SettingsController.php:224` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/SettingsController.php
+++ b/app/Http/Controllers/SettingsController.php
@@ -224 +224 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $movefile = wp_handle_upload($file, $upload_overrides);
```

### 🟡 XSS — `app/Hooks/Handlers/CustomAuthHandler.php:1223` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/CustomAuthHandler.php
+++ b/app/Hooks/Handlers/CustomAuthHandler.php
@@ -1223 +1223 @@
+// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 echo $form; // @phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 SSRF — `app/Services/IntegrityChecker/Api.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $filePath)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Services/IntegrityChecker/Api.php
+++ b/app/Services/IntegrityChecker/Api.php
@@ -99 +99 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($fileUrl, [
```

## Cross-verified false positives

### ⚫ XSS — `app/Hooks/Handlers/CustomAuthHandler.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/CustomAuthHandler.php
+++ b/app/Hooks/Handlers/CustomAuthHandler.php
@@ -1300 +1300 @@
+                // FIX: esc_html( $formData['email'] )   /* or esc_attr / wp_kses_post depending on context */
                 <p class="fls_2fa_instruction"><?php echo esc_html(\sprintf(__('A verification code has been sent to %s. Please provide the code below: ', 'fluent-security'), $formData['email'])) ?></p>
```

### ⚫ XSS — `app/Hooks/Handlers/LoginCustomizerHandler.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/LoginCustomizerHandler.php
+++ b/app/Hooks/Handlers/LoginCustomizerHandler.php
@@ -188 +188 @@
+            // FIX: esc_html( $fullName )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" name="user_full_name" id="user_full_name" class="input" value="<?php echo esc_attr($fullName); ?>" size="100" autocomplete="name" required="required"/>
```

### ⚫ XSS — `app/Hooks/Handlers/LoginCustomizerHandler.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/LoginCustomizerHandler.php
+++ b/app/Hooks/Handlers/LoginCustomizerHandler.php
@@ -193 +193 @@
+            // FIX: esc_html( $password )   /* or esc_attr / wp_kses_post depending on context */
             <input type="password" name="user_password" id="user_password" class="input" value="<?php echo esc_html(htmlspecialchars($password, ENT_QUOTES, 'UTF-8')); ?>" size="50" required="required"/>
```

### ⚫ XSS — `app/Hooks/Handlers/LoginCustomizerHandler.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/LoginCustomizerHandler.php
+++ b/app/Hooks/Handlers/LoginCustomizerHandler.php
@@ -198 +198 @@
+            // FIX: esc_html( $confirmPassword )   /* or esc_attr / wp_kses_post depending on context */
             <input type="password" name="user_confirm_password" value="<?php echo esc_html(htmlspecialchars($confirmPassword, ENT_QUOTES, 'UTF-8')); ?>" id="user_confirm_password" class="input" size="50" required="required"/>
```

---

```
======================================
Round Summary

Target:          fluent-security
Version:         2.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      <input type="checkbox" <?php echo $agreeTerms ? 'checked' : ''; ?> name="agree_t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
