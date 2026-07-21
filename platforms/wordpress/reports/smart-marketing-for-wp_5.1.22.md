# Vulnerability Scan Report — `smart-marketing-for-wp` v5.1.22

- Generated: 2026-07-17 16:26:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95e3ab1e07b7a4682813fb93387575e7500bb4169ae64a48e17c0683c187e4f9`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/partials/egoi-for-wp-admin-ecommerce.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-ecommerce.php
+++ b/admin/partials/egoi-for-wp-admin-ecommerce.php
@@ -72 +72 @@
+						// FIX: esc_html( $result['success'] )   /* or esc_attr / wp_kses_post depending on context */
 						<span id="egoi-success-message" style="display: inline-block; line-height: 22px; font-size: 16px; margin-left: 12px; margin-top: 3px;"><?php echo ! empty( $result['success'] ) ? $result['success'] : ''; ?></span>
```

### 🟠 XSS — `admin/partials/egoi-for-wp-admin-ecommerce.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-ecommerce.php
+++ b/admin/partials/egoi-for-wp-admin-ecommerce.php
@@ -82 +82 @@
+						// FIX: esc_html( $result['error'] )   /* or esc_attr / wp_kses_post depending on context */
 						<span id="egoi-alert-message" style="display: inline-block; line-height: 22px; font-size: 16px; margin-left: 12px; margin-top: 3px;"><?php echo ! empty( $result['error'] ) ? $result['error'] : ''; ?></span>
```

### 🟡 SQLI — `admin/class-egoi-for-wp-admin.php:1345` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-egoi-for-wp-admin.php
+++ b/admin/class-egoi-for-wp-admin.php
@@ -1345 +1345 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $exists )   /* never interpolate raw */
 $exists     = $wpdb->get_results( $sql_exists );
```

### 🟡 SQLI — `admin/class-egoi-for-wp-admin.php:2400` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-egoi-for-wp-admin.php
+++ b/admin/class-egoi-for-wp-admin.php
@@ -2400 +2400 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( $sql );
```

### 🔵 XSS — `admin/class-egoi-for-wp-admin.php:1448` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-egoi-for-wp-admin.php
+++ b/admin/class-egoi-for-wp-admin.php
@@ -1448 +1448 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_json_encode( $this->egoiWpApi->getForms( $_POST['listID'] ) );
```

### ⚪ RCE — `admin/class-egoi-for-wp-admin.php:3383` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-egoi-for-wp-admin.php
+++ b/admin/class-egoi-for-wp-admin.php
@@ -3383 +3383 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
         $response = call_user_func_array([$this->egoiWpApiV3, 'addContact'], $params);
```

### ⚪ XSS — `admin/partials/capture/home.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/capture/home.php
+++ b/admin/partials/capture/home.php
@@ -81 +81 @@
+			// FIX: esc_html( $_GET['highlight'] )   /* or esc_attr / wp_kses_post depending on context */
 			<tr <?php if(isset($_GET['highlight'])) {echo $form == $_GET['highlight'] ? 'class="pulse-highlight"' : ''; }?>>
```

### ⚪ OPEN_REDIRECT — `admin/partials/capture/popup.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/capture/popup.php
+++ b/admin/partials/capture/popup.php
@@ -10 +10 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $id, home_url() ) )
 			wp_redirect( '?page=egoi-4-wp-form&highlight=' . $id );
```

### ⚪ XSS — `admin/partials/egoi-for-wp-admin-ecommerce.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-ecommerce.php
+++ b/admin/partials/egoi-for-wp-admin-ecommerce.php
@@ -68 +68 @@
+			// FIX: esc_html( $result['success'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="egoi-success" style="<?php echo empty( $result['success'] ) ? 'display: none;' : ''; ?>">
```

### ⚪ XSS — `admin/partials/egoi-for-wp-admin-ecommerce.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-ecommerce.php
+++ b/admin/partials/egoi-for-wp-admin-ecommerce.php
@@ -78 +78 @@
+			// FIX: esc_html( $result['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="egoi-alert" style="<?php echo empty( $result['error'] ) ? 'display: none;' : ''; ?>">
```

### ⚪ DESERIALIZE — `public/class-egoi-for-wp-public.php:416` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-egoi-for-wp-public.php
+++ b/public/class-egoi-for-wp-public.php
@@ -416 +416 @@
+			// FIX: json_decode($key) OR unserialize($key, ['allowed_classes' => false])
 			foreach ( unserialize( EFWP_COUNTRY_CODES ) as $key => $value ) {
```

### ⚪ RCE — `public/class-egoi-for-wp-public.php:717` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-egoi-for-wp-public.php
+++ b/public/class-egoi-for-wp-public.php
@@ -717 +717 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 			$value    = isset( $_POST[ $key ] ) ? call_user_func( $sanitize, $_POST[ $key ] ) : '';
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/capture/home.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/capture/home.php
+++ b/admin/partials/capture/home.php
@@ -82 +82 @@
+				// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_textarea($form); ?></td>
```

### ⚫ XSS — `admin/partials/egoi-for-wp-admin-display.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-display.php
+++ b/admin/partials/egoi-for-wp-admin-display.php
@@ -268 +268 @@
+								// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 								<form name='egoi_wp_createlist_form' method='post' action='<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>'>
```

### ⚫ XSS — `admin/partials/egoi-for-wp-admin-lists.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/egoi-for-wp-admin-lists.php
+++ b/admin/partials/egoi-for-wp-admin-lists.php
@@ -54 +54 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form name='egoi_wp_createlist_form' method='post' action='<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>'>
```

### ⚫ XSS — `public/class-egoi-for-wp-public.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-egoi-for-wp-public.php
+++ b/public/class-egoi-for-wp-public.php
@@ -420 +420 @@
+				// FIX: esc_html( $simple_form )   /* or esc_attr / wp_kses_post depending on context */
 				jQuery("#<?php echo esc_attr( $simple_form ); ?> select[name=egoi_country_code]").append("<option selected value=<?php echo esc_attr( $value['prefix'] ); ?>><?php echo esc_textarea( $string ); ?></option>");
```

### ⚫ XSS — `public/class-egoi-for-wp-public.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-egoi-for-wp-public.php
+++ b/public/class-egoi-for-wp-public.php
@@ -424 +424 @@
+				 // FIX: esc_html( $simple_form )   /* or esc_attr / wp_kses_post depending on context */
 				 jQuery("#<?php echo esc_attr( $simple_form ); ?> select[name=egoi_country_code]").append("<option value=<?php echo esc_attr( $value['prefix'] ); ?>><?php echo esc_textarea( $string ); ?></option>");
```

---

```
======================================
Round Summary

Target:          smart-marketing-for-wp
Version:         5.1.22
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 5
Root Cause:      <span id="egoi-success-message" style="display: inline-block; line-height: 22px;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
