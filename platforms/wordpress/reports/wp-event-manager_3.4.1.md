# Vulnerability Scan Report — `wp-event-manager` v3.4.1

- Generated: 2026-07-24 06:45:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `71372f02521257cfbc346d37f267bc8fd4b563f26a55ef7eaae67089f0bdb99a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wp-event-manager-deactivation.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpem_deactivation_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpem_handle_deactivation_form_submission() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpem_deactivation_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wp-event-manager-setup.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpem_save_installation_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpem_save_installation_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -463 +463 @@
+							// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="<?php echo esc_attr($name); ?>[]" placeholder="<?php echo esc_attr($field['placeholder']); ?>" value="<?php echo esc_attr($value); ?>" />
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -466 +466 @@
+									// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 									<img src="<?php echo esc_attr($value); ?>">
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -474 +474 @@
+											// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 											<strong style="display: block; padding-top: 5px;"><?php echo esc_attr(wp_basename($value)); ?></strong>
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -522 +522 @@
+							// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="<?php echo esc_attr($name); ?>[]" placeholder="<?php echo esc_attr($field['placeholder']); ?>" value="<?php echo esc_attr($value); ?>" />
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -525 +525 @@
+									// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 									<img src="<?php echo esc_attr($value); ?>">
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -533 +533 @@
+											// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 											<strong style="display: block; padding-top: 5px;"><?php echo esc_attr(wp_basename($value)); ?></strong>
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -786 +786 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo esc_html($value); ?>
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -825 +825 @@
+												// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 												?>><?php echo esc_html($value); ?></option>
```

### ⚫ XSS — `admin/wp-event-manager-writepanels.php:1090` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wp-event-manager-writepanels.php
+++ b/admin/wp-event-manager-writepanels.php
@@ -1090 +1090 @@
+							// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo esc_html($value); ?>
```

---

```
======================================
Round Summary

Target:          wp-event-manager
Version:         3.4.1
Finding:         broken_access_control via unauth-ajax:wpem_deactivation_form
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 9
Root Cause:      wpem_deactivation_form -> wpem_handle_deactivation_form_submission()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
