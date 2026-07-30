# Vulnerability Scan Report — `download-monitor` v5.2.7

- Generated: 2026-07-30 01:12:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c39b38cfc7d09b7ab8ea109a9ae4000d3f1eb009b261e9821093c10d25e114e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `src/Admin/Extensions.php:760` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Extensions.php
+++ b/src/Admin/Extensions.php
@@ -760 +760 @@
+// FIX: wp_http_validate_url( $api_request ) + host allowlist before the request
 $api_request = wp_remote_get(
```

### 🟡 LFI — `src/AjaxHandler.php:435` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/AjaxHandler.php
+++ b/src/AjaxHandler.php
@@ -435 +435 @@
+// FIX: use an allowlist; validate_file($upsell) and restrict to a known base dir
 include dirname( DLM_PLUGIN_FILE ) . '/src/Admin/UpsellsTemplates/' . $upsell . '-modal-upsell.php';
```

### 🟡 SQLI — `src/KeyGeneration/admin/class-dlm-api-keys-table.php:211` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/KeyGeneration/admin/class-dlm-api-keys-table.php
+++ b/src/KeyGeneration/admin/class-dlm-api-keys-table.php
@@ -211 +211 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results( $query );
```

### 🟡 SSRF — `src/Product/Product.php:183` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Product/Product.php
+++ b/src/Product/Product.php
@@ -183 +183 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟡 SSRF — `src/Product/Product.php:259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Product/Product.php
+++ b/src/Product/Product.php
@@ -259 +259 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟢 LFI — `src/Admin/WritePanels.php:717` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/WritePanels.php
+++ b/src/Admin/WritePanels.php
@@ -717 +717 @@
+// FIX: use an allowlist; validate_file($image_data) and restrict to a known base dir
 $image_data = file_get_contents( $image_url );
```

### 🟢 PATH_TRAVERSAL — `src/Admin/WritePanels.php:723` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/WritePanels.php
+++ b/src/Admin/WritePanels.php
@@ -723 +723 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 if ( ! file_put_contents( $file, $image_data ) ) {
```

### 🟢 FILE_UPLOAD — `src/Admin/WritePanels.php:736` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/src/Admin/WritePanels.php
+++ b/src/Admin/WritePanels.php
@@ -736 +736 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment( $attachment, $file );
```

### 🔵 XSS — `src/TermsAndConditions/classes/class-dlm-tc-download-option.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/TermsAndConditions/classes/class-dlm-tc-download-option.php
+++ b/src/TermsAndConditions/classes/class-dlm-tc-download-option.php
@@ -33 +33 @@
+			// FIX: esc_html( $locked )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="checkbox" name="<?php echo DLM_TC_Constants::META_LOCKED_KEY; ?>" id="<?php echo DLM_TC_Constants::META_LOCKED_KEY; ?>" <?php checked( $locked, 'yes' ); ?> />
```

### ⚪ XSS — `src/Admin/class-dlm-admin-list-table.php:902` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/class-dlm-admin-list-table.php
+++ b/src/Admin/class-dlm-admin-list-table.php
@@ -902 +902 @@
+		// FIX: esc_html( $t_time )   /* or esc_attr / wp_kses_post depending on context */
 		echo apply_filters( 'post_date_column_time', $t_time, $post, 'date', $mode );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/AjaxHandler.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dlm_update_file_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_attachment_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/class-dlm-modal.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:no_access_dlm_xhr_download`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler xhr_no_access_modal() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['dlm_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/class-dlm-admin-list-table.php:1091` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/class-dlm-admin-list-table.php
+++ b/src/Admin/class-dlm-admin-list-table.php
@@ -1091 +1091 @@
+				// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span class="' . esc_attr( $class ) . '">' . esc_html( $loc ) . '</span>';
```

### ⚫ XSS — `src/class-dlm-modal.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/class-dlm-modal.php
+++ b/src/class-dlm-modal.php
@@ -101 +101 @@
+					// FIX: esc_html( $_POST['modal_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post( sanitize_text_field( wp_unslash( $_POST['modal_text'] ) ) );
```

---

```
======================================
Round Summary

Target:          download-monitor
Version:         5.2.7
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 2
Root Cause:      $api_request = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
