# Vulnerability Scan Report — `menu-ordering-reservations` v2.4.4

- Generated: 2026-08-11 22:37:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ef1aeb2ead60f8a931c990918aad84c07072726bf29109cfc2bd003b35757374`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/admin/class-glf-admin-screens.php:359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-glf-admin-screens.php
+++ b/includes/admin/class-glf-admin-screens.php
@@ -359 +359 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'glf_connection_type', $connection_type );
```

### 🟠 SSRF — `includes/utils/class-glf-utils.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/utils/class-glf-utils.php
+++ b/includes/utils/class-glf-utils.php
@@ -38 +38 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url . $action, array(
```

### 🟡 XSS — `includes/admin/settings/customize-button.php:25` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/customize-button.php
+++ b/includes/admin/settings/customize-button.php
@@ -25 +25 @@
+// FIX: esc_html( $iframe_url )   /* or esc_attr / wp_kses_post depending on context */
 <iframe width="100%" height="100%" frameborder="0" src="<?= $iframe_url; ?>"></iframe>
```

### 🟢 XSS — `includes/admin/class-glf-admin-screens.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-glf-admin-screens.php
+++ b/includes/admin/class-glf-admin-screens.php
@@ -187 +187 @@
+// FIX: esc_html( $response[ 'html' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response[ 'html' ];
```

### 🟢 XSS — `includes/utils/class-glf-utils.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/utils/class-glf-utils.php
+++ b/includes/utils/class-glf-utils.php
@@ -47 +47 @@
+// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 die( "Something went wrong: $error_message" );
```

### ⚪ XSS — `includes/admin/screens/screen_options.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/screens/screen_options.php
+++ b/includes/admin/screens/screen_options.php
@@ -53 +53 @@
+// FIX: esc_html( $css_screen_usage )   /* or esc_attr / wp_kses_post depending on context */
 <div id="screen_forgot_password_done" class="screen <?php echo $css_screen_usage; ?> glf-section-content glf-w-544 glf-white-back flx-col flx-align-center glf-spacing-v1">
```

### ⚪ XSS — `includes/admin/screens/screen_options.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/screens/screen_options.php
+++ b/includes/admin/screens/screen_options.php
@@ -68 +68 @@
+// FIX: esc_html( $css_screen_usage )   /* or esc_attr / wp_kses_post depending on context */
 <div id="screen_data_usage" class="screen <?php echo $css_screen_usage; ?> glf-section-overlay">
```

## Cross-verified false positives

### ⚫ SSRF — `restaurant-system.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/restaurant-system.php
+++ b/restaurant-system.php
@@ -317 +317 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( ($get_connection_type === 'staging' ? GLF_STAGING_API_URL : GLF_API_URL) . $route, array(
```

### ⚫ XSS — `restaurant-system.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/restaurant-system.php
+++ b/restaurant-system.php
@@ -101 +101 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( array( 'message' => 'done', 'post' => $_POST ) );
```

---

```
======================================
Round Summary

Target:          menu-ordering-reservations
Version:         2.4.4
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      update_option( 'glf_connection_type', $connection_type );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
