# Vulnerability Scan Report — `cloudinary-image-management-and-manipulation-in-the-cloud-cdn` v3.3.5

- Generated: 2026-07-20 15:34:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99a1c0143eca84b07a64813f3e338ef7a919c4d158f69ace3fef21d0f5760fea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 RCE — `php/class-cache.php:730` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/php/class-cache.php
+++ b/php/class-cache.php
@@ -730 +730 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 				call_user_func( $callback ); // Init the settings.
```

### 🟠 RCE — `php/ui/class-component.php:321` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/php/ui/class-component.php
+++ b/php/ui/class-component.php
@@ -321 +321 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $enabled ) + allowlist
 			$enabled = call_user_func( $enabled, $this );
```

### 🟠 RCE — `php/ui/component/class-on-off.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/php/ui/component/class-on-off.php
+++ b/php/ui/component/class-on-off.php
@@ -226 +226 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 		return true === $this->setting->get_param( 'readonly', false ) || ( is_callable( $this->setting->get_param( 'readonly', false ) ) && call_user_func( $this->setting->get_param( 'readonly' ) ) );
```

### ⚪ XSS — `php/ui/class-component.php:359` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/ui/class-component.php
+++ b/php/ui/class-component.php
@@ -359 +359 @@
+		// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 		echo $return; // phpcs:ignore WordPress.Security.EscapeOutput
```

## Cross-verified false positives

### ⚫ SSRF — `php/class-connect.php:1075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/php/class-connect.php
+++ b/php/class-connect.php
@@ -1075 +1075 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $url, $args );
```

### ⚫ XSS — `php/class-deactivation.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-deactivation.php
+++ b/php/class-deactivation.php
@@ -208 +208 @@
+								// FIX: esc_html( $reason['id'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="radio" name="reason" value="<?php echo esc_attr( $reason['id'] ); ?>" id="reason-<?php echo esc_attr( $reason['id'] ); ?>"/>
```

### ⚫ XSS — `php/class-deactivation.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-deactivation.php
+++ b/php/class-deactivation.php
@@ -209 +209 @@
+								// FIX: esc_html( $reason['id'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label for="reason-<?php echo esc_attr( $reason['id'] ); ?>">
```

### ⚫ XSS — `php/class-deactivation.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-deactivation.php
+++ b/php/class-deactivation.php
@@ -210 +210 @@
+									// FIX: esc_html( $reason['text'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo esc_html( $reason['text'] ); ?>
```

### ⚫ XSS — `php/class-deactivation.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-deactivation.php
+++ b/php/class-deactivation.php
@@ -212 +212 @@
+								// FIX: esc_html( $reason['id'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label for="more-<?php echo esc_attr( $reason['id'] ); ?>" class="more">
```

### ⚫ XSS — `php/class-deactivation.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-deactivation.php
+++ b/php/class-deactivation.php
@@ -214 +214 @@
+									// FIX: esc_html( $reason['id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<textarea name="reason-more" id="more-<?php echo esc_attr( $reason['id'] ); ?>" rows="5"></textarea>
```

### ⚫ XSS — `php/templates/taxonomy-term-transformation-fields.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/templates/taxonomy-term-transformation-fields.php
+++ b/php/templates/taxonomy-term-transformation-fields.php
@@ -51 +51 @@
+					// FIX: esc_html( $setting )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="cloudinary_<?php echo esc_attr( $setting->get_slug() ); ?>"><?php echo esc_html( $setting->get_param( 'title' ) ); ?></label>
```

### ⚫ XSS — `ui-definitions/components/settings.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui-definitions/components/settings.php
+++ b/ui-definitions/components/settings.php
@@ -20 +20 @@
+		// FIX: esc_html( $active_slug )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="cloudinary-active-slug" value="<?php echo esc_attr( $active_slug ); ?>"/>
```

### ⚫ XSS — `ui-definitions/components/settings.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui-definitions/components/settings.php
+++ b/ui-definitions/components/settings.php
@@ -21 +21 @@
+		// FIX: esc_html( $active_slug )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="cld-column <?php echo esc_html( 'column-' . $active_slug ); ?>">
```

---

```
======================================
Round Summary

Target:          cloudinary-image-management-and-manipulation-in-the-cloud-cdn
Version:         3.3.5
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 9
Root Cause:      call_user_func( $callback ); // Init the settings.
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
