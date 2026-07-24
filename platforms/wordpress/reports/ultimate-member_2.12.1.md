# Vulnerability Scan Report — `ultimate-member` v2.12.1

- Generated: 2026-07-24 15:55:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ff762feaa7dc40b4b99617da4c019c60d31cc9f8a8dd21c39cace3341c41e71`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/core/class-password.php:260` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/core/class-password.php
+++ b/includes/core/class-password.php
@@ -260 +260 @@
+					// FIX: strip CR/LF and sanitize before header( $this )
 					$this->setcookie( $rp_cookie, $value );
```

### 🟠 OPEN_REDIRECT — `includes/um-short-functions.php:662` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/um-short-functions.php
+++ b/includes/um-short-functions.php
@@ -662 +662 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 		wp_redirect( $url );
```

### 🟢 RCE — `includes/core/class-form.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/core/class-form.php
+++ b/includes/core/class-form.php
@@ -192 +192 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $arr_options['items'] ) + allowlist
 $arr_options['items'] = call_user_func( $ajax_source_func, $parent_dropdown );
```

### 🟢 RCE — `includes/core/class-form.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/core/class-form.php
+++ b/includes/core/class-form.php
@@ -244 +244 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $arr_options['items'] ) + allowlist
 $arr_options['items'] = call_user_func( $ajax_source_func, $arr_options['field']['parent_dropdown_relationship'] );
```

### ⚪ HEADER_INJECTION — `includes/core/class-password.php:681` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/class-password.php
+++ b/includes/core/class-password.php
@@ -681 +681 @@
+		// FIX: strip CR/LF and sanitize before header( $name )
 		public function setcookie( $name, $value = '', $expire = 0, $path = '' ) {
```

### ⚪ HEADER_INJECTION — `includes/core/class-password.php:695` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/class-password.php
+++ b/includes/core/class-password.php
@@ -695 +695 @@
+			// FIX: strip CR/LF and sanitize before header( $name )
 			setcookie( $name, $value, $expire, $path, COOKIE_DOMAIN, is_ssl(), true );
```

### ⚪ XSS — `includes/um-short-functions.php:633` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/um-short-functions.php
+++ b/includes/um-short-functions.php
@@ -633 +633 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	exit( wp_redirect( $url ) );
```

### ⚪ OPEN_REDIRECT — `includes/um-short-functions.php:633` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/um-short-functions.php
+++ b/includes/um-short-functions.php
@@ -633 +633 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 	exit( wp_redirect( $url ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/um-actions-account.php:885` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:um_request_user_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax um_request_user_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/templates/role/publish.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/role/publish.php
+++ b/includes/admin/templates/role/publish.php
@@ -32 +32 @@
+		// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="submit" value="<?php echo ! empty( $_GET['id'] ) ? esc_attr__( 'Update Role', 'ultimate-member' ) : esc_attr__( 'Create Role', 'ultimate-member' ) ?>" class="button-primary" id="create_role" name="create_role" />
```

### ⚫ XSS — `includes/admin/templates/role/role-edit.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/role/role-edit.php
+++ b/includes/admin/templates/role/role-edit.php
@@ -231 +231 @@
+		// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="role[id]" value="<?php echo isset( $_GET['id'] ) ? esc_attr( sanitize_key( $_GET['id'] ) ) : '' ?>" />
```

### ⚫ XSS — `includes/um-short-functions.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/um-short-functions.php
+++ b/includes/um-short-functions.php
@@ -649 +649 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<script data-cfasync="false" type="text/javascript">window.location = "' . esc_js( $url ) . '"</script>';
```

### ⚫ XSS — `includes/um-short-functions.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/um-short-functions.php
+++ b/includes/um-short-functions.php
@@ -658 +658 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			window.location = '<?php echo esc_js( $url ); ?>';
```

---

```
======================================
Round Summary

Target:          ultimate-member
Version:         2.12.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 4
Root Cause:      $this->setcookie( $rp_cookie, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
