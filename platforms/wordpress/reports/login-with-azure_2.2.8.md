# Vulnerability Scan Report — `login-with-azure` v2.2.8

- Generated: 2026-07-30 01:31:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bcab5c7e9fbc22d441c27a9f8406969b3fd81ba23e22547dec0f1f047521e0d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 25 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/apps/partials/add-oauth-app.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/apps/partials/add-oauth-app.php
+++ b/admin/partials/apps/partials/add-oauth-app.php
@@ -264 +264 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr(
```

### ⚫ XSS — `admin/partials/apps/partials/customization.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/apps/partials/customization.php
+++ b/admin/partials/apps/partials/customization.php
@@ -39 +39 @@
+		// FIX: esc_html( $_GET['app'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo ! empty( $_GET['app'] ) ? esc_attr( $_GET['app'] ) : 'entra-id';
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -165 +165 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -184 +184 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -270 +270 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -290 +290 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -310 +310 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -330 +330 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -353 +353 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -376 +376 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -397 +397 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -417 +417 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -440 +440 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -466 +466 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -487 +487 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -513 +513 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -534 +534 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/class-moazure-admin-menu.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-moazure-admin-menu.php
+++ b/admin/partials/class-moazure-admin-menu.php
@@ -558 +558 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/integrations/class-moazure-third-party-integrations.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/integrations/class-moazure-third-party-integrations.php
+++ b/admin/partials/integrations/class-moazure-third-party-integrations.php
@@ -397 +397 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <a  id="mobacktoaccountsetup_addon" style="display:none;" href="<?php echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_attr( add_query_arg( array( 'tab' => 'account' ), sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>">Back</a>
```

### ⚫ XSS — `admin/partials/microsoft-apps/mail/class-moazure-mail-config.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/microsoft-apps/mail/class-moazure-mail-config.php
+++ b/admin/partials/microsoft-apps/mail/class-moazure-mail-config.php
@@ -69 +69 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/microsoft-apps/power-bi/class-moazure-powerbi-config.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/microsoft-apps/power-bi/class-moazure-powerbi-config.php
+++ b/admin/partials/microsoft-apps/power-bi/class-moazure-powerbi-config.php
@@ -69 +69 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php
+++ b/admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php
@@ -149 +149 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php
+++ b/admin/partials/microsoft-apps/sharepoint/class-moazure-sharepoint-config.php
@@ -297 +297 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_url_raw(
```

### ⚫ XSS — `class-moazure-widget.php:946` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-moazure-widget.php
+++ b/class-moazure-widget.php
@@ -946 +946 @@
+				// FIX: esc_html( $_REQUEST['error_description'] )   /* or esc_attr / wp_kses_post depending on context */
 				exit( esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['error_description'] ) ) ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Ignoring nonce verification because we are fetching data from URL and not on form submission.
```

### ⚫ XSS — `class-moazure-widget.php:948` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-moazure-widget.php
+++ b/class-moazure-widget.php
@@ -948 +948 @@
+				// FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 				exit( esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['error'] ) ) ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Ignoring nonce verification because we are fetching data from URL and not on form submission.
```

---

```
======================================
Round Summary

Target:          login-with-azure
Version:         2.2.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 25
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
