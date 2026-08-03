# Vulnerability Scan Report — `woo-category-slider-grid` v1.7.0

- Generated: 2026-08-03 07:50:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e80d9d814c86a58845d9828140d1b5dd01a1eb280e7cbae7848d423a472fcccb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/partials/wcsp-framework/functions/actions.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wcsp-framework/functions/actions.php
+++ b/admin/partials/wcsp-framework/functions/actions.php
@@ -92 +92 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			delete_option( sanitize_text_field( wp_unslash( $_POST['unique'] ) ) );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-woo-category-slider-import-export.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-category-slider-import-export.php
+++ b/includes/class-woo-category-slider-import-export.php
@@ -107 +107 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export, JSON_PRETTY_PRINT);
```

### ⚫ XSS — `admin/class-woo-category-slider-admin.php:458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-category-slider-admin.php
+++ b/admin/class-woo-category-slider-admin.php
@@ -458 +458 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post( 'Please ' . $type . ' <a href="' . esc_url( $actual_link . $sign . 'sp-wcsp-woo=' . $type ) . '">WooCommerce</a> plugin to make the <b>Reno Product Category</b> work.', 'woo-category-slider-grid' );
```

---

```
======================================
Round Summary

Target:          woo-category-slider-grid
Version:         1.7.0
Finding:         options_write via delete_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      delete_option( sanitize_text_field( wp_unslash( $_POST['unique'] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
