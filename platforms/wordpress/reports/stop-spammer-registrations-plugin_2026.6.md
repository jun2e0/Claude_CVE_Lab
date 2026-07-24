# Vulnerability Scan Report — `stop-spammer-registrations-plugin` v2026.6

- Generated: 2026-07-24 05:37:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `097c38874e6d3d1c3caa1fe6301786625395bf9b45a6d55d128b10113eb587b3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### ⚪ XSS — `settings/ss_challenge.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -222 +222 @@
+				// FIX: esc_html( $chkcaptcha )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="radio" id="chkcaptcha1" name="chkcaptcha" value="N" <?php if ( $chkcaptcha == 'N' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:229` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -229 +229 @@
+				// FIX: esc_html( $chkcaptcha )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="radio" id="chkcaptcha2" name="chkcaptcha" value="G" <?php if ( $chkcaptcha == 'G' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -236 +236 @@
+				// FIX: esc_html( $chkcaptcha )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="radio" id="chkcaptcha3" name="chkcaptcha" value="H" <?php if ( $chkcaptcha == 'H' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:243` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -243 +243 @@
+				// FIX: esc_html( $chkcaptcha )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="radio" id="chkcaptcha4" name="chkcaptcha" value="S" <?php if ( $chkcaptcha == 'S' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -250 +250 @@
+				// FIX: esc_html( $chkcaptcha )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="radio" id="chkcaptcha5" name="chkcaptcha" value="A" <?php if ( $chkcaptcha == 'A' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:260` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -260 +260 @@
+				// FIX: esc_html( $form_captcha_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="checkbox" id="form_captcha_login" name="form_captcha_login" value="Y" <?php if ( isset( $form_captcha_login ) and $form_captcha_login == 'Y' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -267 +267 @@
+				// FIX: esc_html( $form_captcha_registration )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="checkbox" id="form_captcha_registration" name="form_captcha_registration" value="Y" <?php if ( isset( $form_captcha_registration ) and $form_captcha_registration == 'Y' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

### ⚪ XSS — `settings/ss_challenge.php:274` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -274 +274 @@
+				// FIX: esc_html( $form_captcha_comment )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ss_toggle" type="checkbox" id="form_captcha_comment" name="form_captcha_comment" value="Y" <?php if ( isset( $form_captcha_comment ) and $form_captcha_comment == 'Y' ) { echo 'checked="checked"'; } ?>><span><small></small></span>
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `classes/ss_challenge.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ss_challenge.php
+++ b/classes/ss_challenge.php
@@ -101 +101 @@
+									// FIX: json_decode($_POST) OR unserialize($_POST, ['allowed_classes' => false])
 									$_POST = unserialize( base64_decode( $kp ), ['allowed_classes' => false] );
```

### ⚫ DESERIALIZE — `classes/ss_challenge.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ss_challenge.php
+++ b/classes/ss_challenge.php
@@ -133 +133 @@
+									// FIX: json_decode($_POST) OR unserialize($_POST, ['allowed_classes' => false])
 									$_POST = unserialize( base64_decode( $kp ), ['allowed_classes' => false] );
```

### ⚫ DESERIALIZE — `classes/ss_challenge.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ss_challenge.php
+++ b/classes/ss_challenge.php
@@ -196 +196 @@
+								// FIX: json_decode($_POST) OR unserialize($_POST, ['allowed_classes' => false])
 								$_POST = unserialize( base64_decode( $kp ), ['allowed_classes' => false] );
```

### ⚫ DESERIALIZE — `classes/ss_challenge.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ss_challenge.php
+++ b/classes/ss_challenge.php
@@ -220 +220 @@
+								// FIX: json_decode($_POST) OR unserialize($_POST, ['allowed_classes' => false])
 								$_POST = unserialize( base64_decode( $kp ), ['allowed_classes' => false] );
```

### ⚫ XSS — `settings/ss_challenge.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -148 +148 @@
+		// FIX: esc_html( $rejectmessage )   /* or esc_attr / wp_kses_post depending on context */
 		<textarea id="rejectmessage" name="rejectmessage" cols="40" rows="5"><?php echo wp_kses_post( $rejectmessage ); ?></textarea>
```

### ⚫ XSS — `settings/ss_challenge.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -161 +161 @@
+		// FIX: esc_html( $redirurl )   /* or esc_attr / wp_kses_post depending on context */
 		<input size="77" name="redirurl" type="text" placeholder="e.g. https://example.com/privacy-policy/" value="<?php echo esc_url( $redirurl ); ?>"></span>
```

### ⚫ XSS — `settings/ss_challenge.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/ss_challenge.php
+++ b/settings/ss_challenge.php
@@ -189 +189 @@
+		// FIX: esc_html( $wlreqmail )   /* or esc_attr / wp_kses_post depending on context */
 		<input id="ssinput" size="48" name="wlreqmail" type="text" value="<?php echo esc_attr( $wlreqmail ); ?>"></span>
```

---

```
======================================
Round Summary

Target:          stop-spammer-registrations-plugin
Version:         2026.6
Finding:         xss via echo
Status:          needs_review
Candidates:      8  FalsePositives(x-verified): 7
Root Cause:      <input class="ss_toggle" type="radio" id="chkcaptcha1" name="chkcaptcha" value="
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
