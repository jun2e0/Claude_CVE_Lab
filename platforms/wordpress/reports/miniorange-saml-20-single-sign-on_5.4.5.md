# Vulnerability Scan Report — `miniorange-saml-20-single-sign-on` v5.4.5

- Generated: 2026-07-22 09:37:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df8435090c26e74f2b577044f35b2de009df4af4d4dfae70089c46b06d14dc01`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `notices/class-mo-saml-black-friday-sale.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mo_saml_dismiss_black_friday_sale_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_black_friday_sale_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/mo-saml-plugin-core.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -66 +66 @@
-							<a id="mo_saml_modal_dismiss" onclick="document.forms['mo_saml_welcome_form'].submit();" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'addons' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'add-ons', 'miniorange-saml-20-single-sign-on' ); ?></a> 
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
+							<a id="mo_saml_modal_dismiss" onclick="document.forms['mo_saml_welcome_form'].submit();" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'addons' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'add-ons', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -209 +209 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="sp-meta-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( 'config' === $active_tab ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'config' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Service Provider Metadata', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -210 +210 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="sp-setup-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( 'save' === $active_tab ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'save' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'IDP Configuration', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -211 +211 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="attr-role-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( ( 'role' === $active_tab || 'attribute' === $active_tab ) ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'role' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Attribute/Role Mapping', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -212 +212 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="redir-sso-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( ( 'sso-links' === $active_tab || 'redirection' === $active_tab ) ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'sso-links' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Redirection & SSO Links', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -213 +213 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="addon-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( 'addons' === $active_tab ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'addons' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Add-Ons', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

### ⚫ XSS — `views/mo-saml-plugin-core.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-saml-plugin-core.php
+++ b/views/mo-saml-plugin-core.php
@@ -214 +214 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a id="acc-tab" class="mo-saml-nav-tab-cstm <?php echo esc_html( ( 'account-setup' === $active_tab ? 'mo-saml-nav-tab-active' : '' ) ); ?>" href="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( add_query_arg( array( 'tab' => 'account-setup' ), esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) : ''; ?>"><?php esc_html_e( 'Account Setup', 'miniorange-saml-20-single-sign-on' ); ?></a>
```

---

```
======================================
Round Summary

Target:          miniorange-saml-20-single-sign-on
Version:         5.4.5
Finding:         broken_access_control via authed-ajax:mo_saml_dismiss_black_friday_sale_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 7
Root Cause:      wp_ajax_mo_saml_dismiss_black_friday_sale_notice -> dismiss_black_friday_sale_no
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
