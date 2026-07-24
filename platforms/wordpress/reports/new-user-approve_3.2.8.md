# Vulnerability Scan Report — `new-user-approve` v3.2.8

- Generated: 2026-07-24 07:21:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac9d71b65c6b4be9e6ecf1a3cad0000d052d1ddc064227f0c855ec85b195be49`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ LFI — `includes/end-points/class-users-api.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/end-points/class-users-api.php
+++ b/includes/end-points/class-users-api.php
@@ -319 +319 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = file_get_contents( 'php://input' );
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `includes/class-nua-invitation-code.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-nua-invitation-code.php
+++ b/includes/class-nua-invitation-code.php
@@ -354 +354 @@
-						value="<?php echo esc_attr( isset( $_POST[ 'nua_invitation_code-' . esc_attr( $form_id ) ] ) ? sanitize_text_field( wp_unslash( $_POST[ 'nua_invitation_code-' . esc_attr( $form_id ) ] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>"> 
+						// FIX: esc_html( $_POST[ 'nua_invitation_code-' . esc_attr( $form_id ) ] )   /* or esc_attr / wp_kses_post depending on context */
+						value="<?php echo esc_attr( isset( $_POST[ 'nua_invitation_code-' . esc_attr( $form_id ) ] ) ? sanitize_text_field( wp_unslash( $_POST[ 'nua_invitation_code-' . esc_attr( $form_id ) ] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>">
```

### ⚫ XSS — `includes/class-nua-jetformbuilder.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-nua-jetformbuilder.php
+++ b/includes/class-nua-jetformbuilder.php
@@ -71 +71 @@
+						// FIX: esc_html( $_POST['nua_invitation_code_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo isset( $_POST['nua_invitation_code_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nua_invitation_code_nonce'] ) ), 'nua_invitation_code_action' ) && isset( $_POST['nua_invitation_code'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['nua_invitation_code'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `includes/memberpress.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/memberpress.php
+++ b/includes/memberpress.php
@@ -43 +43 @@
+			// FIX: esc_html( $_POST['nua_invitation_code'] )   /* or esc_attr / wp_kses_post depending on context */
 			value="<?php echo esc_attr( isset( $_POST['nua_invitation_code'] ) ? sanitize_text_field( wp_unslash( $_POST['nua_invitation_code'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>"
```

---

```
======================================
Round Summary

Target:          new-user-approve
Version:         3.2.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
