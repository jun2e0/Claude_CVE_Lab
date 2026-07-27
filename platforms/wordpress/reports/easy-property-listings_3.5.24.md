# Vulnerability Scan Report — `easy-property-listings` v3.5.24

- Generated: 2026-07-27 06:39:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `618ce2fed1a5099d51f59d18c7c72494e594554408c5dccdbb660385e5c50ea9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/includes/admin/admin-functions.php:656` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/includes/admin/admin-functions.php
+++ b/lib/includes/admin/admin-functions.php
@@ -656 +656 @@
+	// FIX: use an allowlist; validate_file($imported_raw_data) and restrict to a known base dir
 	$imported_raw_data = file_get_contents( $tmp_name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟡 SSRF — `lib/includes/class-epl-license.php:280` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-epl-license.php
+++ b/lib/includes/class-epl-license.php
@@ -280 +280 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `lib/includes/class-epl-sl-plugin-updater.php:506` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-epl-sl-plugin-updater.php
+++ b/lib/includes/class-epl-sl-plugin-updater.php
@@ -506 +506 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 DESERIALIZE — `lib/includes/class-epl-sl-plugin-updater.php:520` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-epl-sl-plugin-updater.php
+++ b/lib/includes/class-epl-sl-plugin-updater.php
@@ -520 +520 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 XSS — `lib/includes/admin/admin-functions.php:635` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/includes/admin/admin-functions.php
+++ b/lib/includes/admin/admin-functions.php
@@ -635 +635 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo epl_serialize( $export ); // phpcs:ignore
```

### 🔵 LFI — `lib/includes/class-epl-metabox.php:389` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-epl-metabox.php
+++ b/lib/includes/class-epl-metabox.php
@@ -389 +389 @@
+												// FIX: use an allowlist; validate_file($_POST['post_type']) and restrict to a known base dir
 												if ( ! in_array( $_POST['post_type'], $field['include'] ) ) { // phpcs:ignore
```

### 🔵 LFI — `lib/meta-boxes/meta-boxes.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/meta-boxes/meta-boxes.php
+++ b/lib/meta-boxes/meta-boxes.php
@@ -211 +211 @@
+											// FIX: use an allowlist; validate_file($_POST['post_type']) and restrict to a known base dir
 											if ( ! in_array( $_POST['post_type'], $field['include'], true ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/includes/functions.php:2108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:epl_search_listing`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler epl_search_listing() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `lib/includes/admin/contacts/class-epl-contact-reports-table.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/includes/admin/contacts/class-epl-contact-reports-table.php
+++ b/lib/includes/admin/contacts/class-epl-contact-reports-table.php
@@ -97 +97 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `lib/includes/admin/contacts/class-epl-contact-reports-table.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/includes/admin/contacts/class-epl-contact-reports-table.php
+++ b/lib/includes/admin/contacts/class-epl-contact-reports-table.php
@@ -100 +100 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          easy-property-listings
Version:         3.5.24
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $imported_raw_data = file_get_contents( $tmp_name ); // phpcs:ignore WordPress.W
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
