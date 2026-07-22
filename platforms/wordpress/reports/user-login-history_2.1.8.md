# Vulnerability Scan Report — `user-login-history` v2.1.8

- Generated: 2026-07-22 09:39:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1bb99c4c02eba8e27c8cb11cafb77669dc86cc7a42beb18a99a77ac30991b6ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `inc/common/helpers/class-error-log.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/inc/common/helpers/class-error-log.php
+++ b/inc/common/helpers/class-error-log.php
@@ -35 +35 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 file_put_contents( $log_file, $entry, FILE_APPEND | LOCK_EX );
```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/views/forms/filter.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -22 +22 @@
+		// FIX: esc_html( $faulh_the_get['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $faulh_the_get['page'] ) ) ); ?>" />
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -26 +26 @@
+			// FIX: esc_html( $faulh_the_get['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="date-input" readonly autocomplete="off" placeholder="<?php esc_html_e( 'From', 'user-login-history' ); ?>" id="date_from" name="date_from" value="<?php echo isset( $faulh_the_get['date_from'] ) ? esc_attr( $faulh_the_get['date_from'] ) : ''; ?>" >
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -27 +27 @@
+			// FIX: esc_html( $faulh_the_get['date_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="date-input" readonly autocomplete="off" placeholder="<?php esc_html_e( 'To', 'user-login-history' ); ?>" name="date_to" id="date_to" value="<?php echo isset( $faulh_the_get['date_to'] ) ? esc_attr( $faulh_the_get['date_to'] ) : ''; ?>" >
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -33 +33 @@
+			// FIX: esc_html( $faulh_the_get['user_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="user_id"><?php esc_html_e( 'User ID', 'user-login-history' ); ?></label><input id="user_id" min="1" type="number" placeholder="<?php esc_html_e( 'Enter User ID', 'user-login-history' ); ?>" name="user_id" value="<?php echo isset( $faulh_the_get['user_id'] ) ? esc_attr( $faulh_the_get['user_id'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -34 +34 @@
+			// FIX: esc_html( $faulh_the_get['username'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="username"><?php esc_html_e( 'Username', 'user-login-history' ); ?></label><input id="username" placeholder="<?php esc_html_e( 'Enter Username', 'user-login-history' ); ?>" name="username" value="<?php echo isset( $faulh_the_get['username'] ) ? esc_attr( $faulh_the_get['username'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -35 +35 @@
+			// FIX: esc_html( $faulh_the_get['country_name'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="country" ><?php esc_html_e( 'Country', 'user-login-history' ); ?></label><input id="country" placeholder="<?php esc_html_e( 'Enter Country', 'user-login-history' ); ?>" name="country_name" value="<?php echo isset( $faulh_the_get['country_name'] ) ? esc_attr( $faulh_the_get['country_name'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -36 +36 @@
+			// FIX: esc_html( $faulh_the_get['browser'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="browser" ><?php esc_html_e( 'Browser', 'user-login-history' ); ?></label><input id="browser" placeholder="<?php esc_html_e( 'Enter Browser', 'user-login-history' ); ?>" name="browser" value="<?php echo isset( $faulh_the_get['browser'] ) ? esc_attr( $faulh_the_get['browser'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -37 +37 @@
+			// FIX: esc_html( $faulh_the_get['operating_system'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="operating_system" ><?php esc_html_e( 'Operating System', 'user-login-history' ); ?></label><input  id="operating_system" placeholder="<?php esc_html_e( 'Enter Operating System', 'user-login-history' ); ?>" name="operating_system" value="<?php echo isset( $faulh_the_get['operating_system'] ) ? esc_attr( $faulh_the_get['operating_system'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -38 +38 @@
+			// FIX: esc_html( $faulh_the_get['ip_address'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="ip_address" ><?php esc_html_e( 'IP Address', 'user-login-history' ); ?></label><input id="ip_address" placeholder="<?php esc_html_e( 'Enter IP Address', 'user-login-history' ); ?>" name="ip_address" value="<?php echo isset( $faulh_the_get['ip_address'] ) ? esc_attr( $faulh_the_get['ip_address'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -40 +40 @@
+			// FIX: esc_html( $faulh_the_get['blog_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div><label for="blog_id" ><?php esc_html_e( 'Blog ID', 'user-login-history' ); ?></label><input id="blog_id" placeholder="<?php esc_html_e( 'Blog ID', 'user-login-history' ); ?>" name="blog_id" value="<?php echo isset( $faulh_the_get['blog_id'] ) ? esc_attr( $faulh_the_get['blog_id'] ) : ''; ?>" ></div>
```

### ⚫ XSS — `inc/admin/views/forms/filter.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/forms/filter.php
+++ b/inc/admin/views/forms/filter.php
@@ -80 +80 @@
+			// FIX: esc_html( $faulh_the_get['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="faulh-cancel-btn" href="<?php echo esc_url( 'admin.php?page=' . $faulh_the_get['page'] ); ?>"><?php esc_html_e( 'CANCEL', 'user-login-history' ); ?></a>
```

### ⚫ XSS — `inc/frontend/views/forms/filter.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/frontend/views/forms/filter.php
+++ b/inc/frontend/views/forms/filter.php
@@ -25 +25 @@
+			// FIX: esc_html( $faulh_the_get['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="faulh-date-inputs" readonly type="text" autocomplete="off" placeholder="<?php echo esc_attr( __( 'From', 'user-login-history' ) ); ?>" id="date_from" name="date_from" value="<?php echo isset( $faulh_the_get['date_from'] ) ? esc_attr( sanitize_text_field( $faulh_the_get['date_from'] ) ) : ''; ?>">
```

### ⚫ XSS — `inc/frontend/views/forms/filter.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/frontend/views/forms/filter.php
+++ b/inc/frontend/views/forms/filter.php
@@ -29 +29 @@
+			// FIX: esc_html( $faulh_the_get['date_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="faulh-date-inputs" readonly type="text" autocomplete="off" placeholder="<?php echo esc_attr( __( 'To', 'user-login-history' ) ); ?>" id="date_to" name="date_to" value="<?php echo isset( $faulh_the_get['date_to'] ) ? esc_attr( sanitize_text_field( $faulh_the_get['date_to'] ) ) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          user-login-history
Version:         2.1.8
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 13
Root Cause:      file_put_contents( $log_file, $entry, FILE_APPEND | LOCK_EX );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
