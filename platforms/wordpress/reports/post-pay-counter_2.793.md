# Vulnerability Scan Report — `post-pay-counter` v2.793

- Generated: 2026-07-27 04:51:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bae2199cffa1467b8a3e1a935fca25d5e4b544ffd9b77f03ddec77c7cb394db4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `classes/ppc_general_functions_class.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/ppc_general_functions_class.php
+++ b/classes/ppc_general_functions_class.php
@@ -326 +326 @@
+			// FIX: strip CR/LF and sanitize before header( $ppc_global_settings['current_page'] )
 			setcookie( 'ppc_'.$ppc_global_settings['current_page'].'_orderby', htmlentities( $_GET['orderby'] ), time()+(86400*180) );
```

### 🟠 HEADER_INJECTION — `classes/ppc_general_functions_class.php:329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/ppc_general_functions_class.php
+++ b/classes/ppc_general_functions_class.php
@@ -329 +329 @@
+				// FIX: strip CR/LF and sanitize before header( $ppc_global_settings['current_page'] )
 				setcookie( 'ppc_'.$ppc_global_settings['current_page'].'_order', htmlentities( $_GET['order'] ), time()+(86400*180) );
```

### 🟡 XSS — `classes/ppc_ajax_functions_class.php:150` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_ajax_functions_class.php
+++ b/classes/ppc_ajax_functions_class.php
@@ -150 +150 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'ppc_html_personalize_list_print_user', $html, $single );
```

### 🟡 XSS — `classes/ppc_system_info_class.php:53` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_system_info_class.php
+++ b/classes/ppc_system_info_class.php
@@ -53 +53 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
```

### 🟢 XSS — `classes/ppc_ajax_functions_class.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/classes/ppc_ajax_functions_class.php
+++ b/classes/ppc_ajax_functions_class.php
@@ -354 +354 @@
+// FIX: esc_html( $license_deactivate )   /* or esc_attr / wp_kses_post depending on context */
 if( is_wp_error( $license_deactivate ) ) die( $license_deactivate->get_error_message() );
```

### 🔵 XSS — `classes/ppc_ajax_functions_class.php:332` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_ajax_functions_class.php
+++ b/classes/ppc_ajax_functions_class.php
@@ -332 +332 @@
+        // FIX: esc_html( $license_activate )   /* or esc_attr / wp_kses_post depending on context */
         if( is_wp_error( $license_activate ) ) die( $license_activate->get_error_message() );
```

### 🔵 XSS — `classes/ppc_system_info_class.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_system_info_class.php
+++ b/classes/ppc_system_info_class.php
@@ -143 +143 @@
+		// FIX: esc_html( $_POST['ppc-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 		die( wp_strip_all_tags( $_POST['ppc-sysinfo'] ) );
```

## Cross-verified false positives

### ⚫ XSS — `classes/ppc_html_functions_class.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_html_functions_class.php
+++ b/classes/ppc_html_functions_class.php
@@ -140 +140 @@
+				// FIX: esc_html( $ppc_global_settings['stats_menu_link'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo admin_url( $ppc_global_settings['stats_menu_link'].'&amp;tstart='.$ppc_global_settings['stats_tstart'].'&amp;tend='.$ppc_global_settings['stats_tend'].'&amp;ppc-time-range='.esc_attr( $_REQUEST['ppc-time-range'] ) ); ?>" title="<?php _e( 'Back to general' , 'post-pay-counter'); ?>"><?php _e( 'Back to general' , 'post-pay-counter'); ?></a>
```

### ⚫ XSS — `classes/ppc_welcome_class.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_welcome_class.php
+++ b/classes/ppc_welcome_class.php
@@ -76 +76 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php if( $selected == 'ppc-about' ) echo 'nav-tab-active'; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'ppc-about' ), 'index.php' ) ) ); ?>">
```

### ⚫ XSS — `classes/ppc_welcome_class.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ppc_welcome_class.php
+++ b/classes/ppc_welcome_class.php
@@ -79 +79 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php if( $selected == 'ppc-changelog' ) echo 'nav-tab-active'; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'ppc-changelog' ), 'index.php' ) ) ); ?>">
```

---

```
======================================
Round Summary

Target:          post-pay-counter
Version:         2.793
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      setcookie( 'ppc_'.$ppc_global_settings['current_page'].'_orderby', htmlentities(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
