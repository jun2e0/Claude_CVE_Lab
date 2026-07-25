# Vulnerability Scan Report — `yml-for-yandex-market` v5.6.1

- Generated: 2026-07-25 10:05:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac70dc4cb9b3f214c4ec9e479a9c189302db4e8b8e883ab586e562ca90aea283`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/debug-page/views/html-admin-debug-page.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/debug-page/views/html-admin-debug-page.php
+++ b/admin/partials/debug-page/views/html-admin-debug-page.php
@@ -33 +33 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>" method="post"
```

### ⚫ XSS — `admin/partials/debug-page/views/html-admin-debug-page.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/debug-page/views/html-admin-debug-page.php
+++ b/admin/partials/debug-page/views/html-admin-debug-page.php
@@ -42 +42 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>" method="post"
```

### ⚫ XSS — `admin/partials/settings-page/class-y4ym-feeds-list-table.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/class-y4ym-feeds-list-table.php
+++ b/admin/partials/settings-page/class-y4ym-feeds-list-table.php
@@ -61 +61 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<input type="hidden" name="page" value="%s" />', esc_attr( $_REQUEST['page'] ) );
```

### ⚫ XSS — `admin/partials/settings-page/views/html-admin-list-feeds.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/views/html-admin-list-feeds.php
+++ b/admin/partials/settings-page/views/html-admin-list-feeds.php
@@ -18 +18 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>" method="post" enctype="multipart/form-data">
```

### ⚫ XSS — `admin/partials/settings-page/views/html-admin-settings-feed.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/views/html-admin-settings-feed.php
+++ b/admin/partials/settings-page/views/html-admin-settings-feed.php
@@ -46 +46 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>"
```

### ⚫ XSS — `includes/feedback/class-y4ym-feedback.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feedback/class-y4ym-feedback.php
+++ b/includes/feedback/class-y4ym-feedback.php
@@ -130 +130 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>" method="post"
```

### ⚫ XSS — `includes/updates/class-y4ym-plugin-form-activate.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updates/class-y4ym-plugin-form-activate.php
+++ b/includes/updates/class-y4ym-plugin-form-activate.php
@@ -133 +133 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo esc_url( sanitize_text_field( $_SERVER['REQUEST_URI'] ) ); ?>" method="post"
```

---

```
======================================
Round Summary

Target:          yml-for-yandex-market
Version:         5.6.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
