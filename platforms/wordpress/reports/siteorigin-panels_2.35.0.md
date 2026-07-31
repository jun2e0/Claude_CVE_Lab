# Vulnerability Scan Report — `siteorigin-panels` v2.35.0

- Generated: 2026-07-31 07:25:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19cec23aff10266ff1ec9baf46c87b5d509124ddc8a6d79617d71b8b181263cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin-layouts.php:567` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -567 +567 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### 🟡 XSS — `inc/admin.php:1638` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1638 +1638 @@
+// FIX: esc_html( $rendered_layout )   /* or esc_attr / wp_kses_post depending on context */
 echo $rendered_layout;
```

### 🟡 XSS — `tpl/live-editor-preview.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tpl/live-editor-preview.php
+++ b/tpl/live-editor-preview.php
@@ -38 +38 @@
+// FIX: esc_html( $builder_id )   /* or esc_attr / wp_kses_post depending on context */
 echo SiteOrigin_Panels_Admin::render_and_restore_post_globals( $builder_id, true, $data );
```

### 🟢 OPTIONS_WRITE — `inc/settings.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings.php
+++ b/inc/settings.php
@@ -64 +64 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'siteorigin_panels_settings', $current_settings );
```

### 🟢 OPTIONS_WRITE — `inc/settings.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings.php
+++ b/inc/settings.php
@@ -96 +96 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'siteorigin_panels_settings', $current_settings );
```

### 🟢 OPTIONS_WRITE — `inc/settings.php:755` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings.php
+++ b/inc/settings.php
@@ -755 +755 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'siteorigin_installer', (string) rest_sanitize_boolean( $values['installer'] ) );
```

### 🟢 OPTIONS_WRITE — `inc/settings.php:760` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings.php
+++ b/inc/settings.php
@@ -760 +760 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'siteorigin_panels_settings', $values );
```

### 🔵 LFI — `inc/admin-layouts.php:649` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -649 +649 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents( $_FILES['panels_import_data']['tmp_name'] );
```

### 🔵 XSS — `inc/admin.php:1586` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1586 +1586 @@
+		// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 		echo $form;
```

### 🔵 OPTIONS_WRITE — `inc/installer/siteorigin-installer.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/installer/siteorigin-installer.php
+++ b/inc/installer/siteorigin-installer.php
@@ -96 +96 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'siteorigin_installer', rest_sanitize_boolean( $_POST['status'] ) );
```

### ⚪ LFI — `inc/admin-layouts.php:710` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -710 +710 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents( $json_file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin-layouts.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_panels_directory_enable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax action_directory_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/installer/siteorigin-installer.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax installer_status_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/installer/inc/admin.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin-layouts.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -685 +685 @@
+// FIX: esc_html( $decoded_export_data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $decoded_export_data );
```

### ⚫ XSS — `inc/admin.php:1553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1553 +1553 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $return );
```

### ⚫ LFI — `inc/admin-layouts.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -530 +530 @@
+					// FIX: use an allowlist; validate_file($panels_data) and restrict to a known base dir
 					$panels_data = json_decode( file_get_contents( $filename ), true );
```

### ⚫ XSS — `inc/admin.php:1495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -1495 +1495 @@
+		// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::render_and_restore_post_globals( (int) $_POST['post_id'], false, $panels_data );
```

### ⚫ XSS — `inc/admin-layouts.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-layouts.php
+++ b/inc/admin-layouts.php
@@ -660 +660 @@
+		// FIX: esc_html( $panels_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $panels_data );
```

---

```
======================================
Round Summary

Target:          siteorigin-panels
Version:         2.35.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_get( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
