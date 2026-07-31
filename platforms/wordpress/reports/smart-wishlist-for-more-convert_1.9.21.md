# Vulnerability Scan Report — `smart-wishlist-for-more-convert` v1.9.21

- Generated: 2026-07-31 14:56:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2855e2e476ff12a9b7e1ff3dc5664f6e7c7db0fa171490b113d44a007931877a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-wlfmc-api.php:343` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wlfmc-api.php
+++ b/includes/class-wlfmc-api.php
@@ -343 +343 @@
+			// FIX: use an allowlist; validate_file($fragment_json) and restrict to a known base dir
 			$fragment_json = isset( $_FILES['fragments_file']['tmp_name'] ) && is_uploaded_file( $_FILES['fragments_file']['tmp_name'] ) ? file_get_contents( $_FILES['fragments_file']['tmp_name'] ) : false; // phpcs:ignore
```

### 🟡 LFI — `options/class-mct-ajax-handler.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/options/class-mct-ajax-handler.php
+++ b/options/class-mct-ajax-handler.php
@@ -56 +56 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
```

### 🟢 OPTIONS_WRITE — `options/class-mct-admin.php:321` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/options/class-mct-admin.php
+++ b/options/class-mct-admin.php
@@ -321 +321 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->options['id'], $saved_options );
```

### 🟢 OPTIONS_WRITE — `options/class-mct-admin.php:370` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/options/class-mct-admin.php
+++ b/options/class-mct-admin.php
@@ -370 +370 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->options['id'], $saved_options );
```

### 🔵 LFI — `includes/class-wlfmc-ajax-handler.php:1004` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wlfmc-ajax-handler.php
+++ b/includes/class-wlfmc-ajax-handler.php
@@ -1004 +1004 @@
+			// FIX: use an allowlist; validate_file($fragment_json) and restrict to a known base dir
 			$fragment_json = isset( $_FILES['fragments_file']['tmp_name'] ) && is_uploaded_file( $_FILES['fragments_file']['tmp_name'] ) ? file_get_contents( $_FILES['fragments_file']['tmp_name'] ) : false;// phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integrations/us-core.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wlfmc_us_core_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wlfmc_us_core_admin_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-ajax-handler.php:639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-ajax-handler.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-ajax-handler.php
@@ -639 +639 @@
+// FIX: json_decode($email_options) OR unserialize($email_options, ['allowed_classes' => false])
 $email_options          = maybe_unserialize( $email_row->email_options );
```

### ⚫ XSS — `includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php
+++ b/includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php
@@ -264 +264 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php
+++ b/includes/marketing-toolkits/analytics/demo-tables/class-wlfmc-analytics-products-table-demo.php
@@ -267 +267 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-admin.php:1145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-admin.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-admin.php
@@ -1145 +1145 @@
+					// FIX: esc_html( $_GET['automation_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="automation_id" value="<?php echo isset( $_GET['automation_id'] ) ? absint( $_GET['automation_id'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification ?>" />
```

### ⚫ XSS — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php
@@ -421 +421 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-item-table.php
@@ -424 +424 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php
@@ -424 +424 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';// phpcs:ignore WordPress.Security.NonceVerification
```

### ⚫ XSS — `includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php:427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php
+++ b/includes/marketing-toolkits/email-automation/class-wlfmc-automation-table.php
@@ -427 +427 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';// phpcs:ignore WordPress.Security.NonceVerification
```

### ⚫ XSS — `options/class-mct-fields.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/class-mct-fields.php
+++ b/options/class-mct-fields.php
@@ -429 +429 @@
+															// FIX: esc_html( $type_class )   /* or esc_attr / wp_kses_post depending on context */
 															<a class="nav-tab <?php echo ( true === $type_class ) ? 'external-link' : ''; ?> <?php echo ( $current_tab === $i ) ? 'nav-tab-active' : ''; ?>" href="<?php echo true === $type_class ? esc_url( $url ) : '#' . esc_attr( $i ); ?>"><?php echo esc_attr( $tab ); ?></a>
```

---

```
======================================
Round Summary

Target:          smart-wishlist-for-more-convert
Version:         1.9.21
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 9
Root Cause:      $fragment_json = isset( $_FILES['fragments_file']['tmp_name'] ) && is_uploaded_f
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
