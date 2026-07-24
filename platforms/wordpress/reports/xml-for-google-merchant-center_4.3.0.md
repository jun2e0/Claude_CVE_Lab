# Vulnerability Scan Report — `xml-for-google-merchant-center` v4.3.0

- Generated: 2026-07-24 18:27:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1fab0ca5a2cda4d71768ec83a26e4918463763d80dfc8014deb7fc18fec5cc0`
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
 							<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post"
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
 							<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post"
```

### ⚫ XSS — `admin/partials/settings-page/class-xfgmc-feeds-list-table.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/class-xfgmc-feeds-list-table.php
+++ b/admin/partials/settings-page/class-xfgmc-feeds-list-table.php
@@ -60 +60 @@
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
 	<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post" enctype="multipart/form-data">
```

### ⚫ XSS — `admin/partials/settings-page/views/html-admin-settings-feed.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings-page/views/html-admin-settings-feed.php
+++ b/admin/partials/settings-page/views/html-admin-settings-feed.php
@@ -45 +45 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post"
```

### ⚫ XSS — `includes/class-xfgmc-feedback.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-xfgmc-feedback.php
+++ b/includes/class-xfgmc-feedback.php
@@ -129 +129 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post" enctype="multipart/form-data">
```

### ⚫ XSS — `includes/updates/class-xfgmc-plugin-form-activate.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updates/class-xfgmc-plugin-form-activate.php
+++ b/includes/updates/class-xfgmc-plugin-form-activate.php
@@ -130 +130 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post" enctype="multipart/form-data">
```

---

```
======================================
Round Summary

Target:          xml-for-google-merchant-center
Version:         4.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
