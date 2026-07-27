# Vulnerability Scan Report — `idx-broker-platinum` v3.2.8

- Generated: 2026-07-27 06:13:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66c60da89a4ef96d5e9fabc1d08db3400a0ddb7a1d195e6a2393821630b95749`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 11 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟡 XSS — `add-ons/listings/includes/views/reorder-tax.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/views/reorder-tax.php
+++ b/add-ons/listings/includes/views/reorder-tax.php
@@ -74 +74 @@
+// FIX: esc_html( $wp_listings_taxes )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $wp_listings_taxes; ?>
```

### 🔵 SSRF — `idx/views/search-management.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/idx/views/search-management.php
+++ b/idx/views/search-management.php
@@ -250 +250 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_request( $api_url, $args );
```

### 🔵 SSRF — `idx/views/search-management.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/idx/views/search-management.php
+++ b/idx/views/search-management.php
@@ -290 +290 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_request( $api_url, $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_edit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_edit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_note_add`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_note_add() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_note_edit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_note_edit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_property_add`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_property_add() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_property_edit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_property_edit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_note_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_note_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_property_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_property_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/lead-management.php:104` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_search_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_search_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/search-management.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_search_add`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_search_add() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/search-management.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_lead_search_add`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_lead_search_add() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `idx/views/search-management.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:idx_search_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax idx_search_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `idx/leads/class-gravity-forms.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/idx/leads/class-gravity-forms.php
+++ b/idx/leads/class-gravity-forms.php
@@ -69 +69 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect($_SERVER['HTTP_REFERER']);
```

### ⚫ SSRF — `idx/views/lead-management.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -164 +164 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -212 +212 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -251 +251 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -292 +292 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -342 +342 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -393 +393 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -433 +433 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -472 +472 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -510 +510 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/lead-management.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/idx/views/lead-management.php
+++ b/idx/views/lead-management.php
@@ -548 +548 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $args );
```

### ⚫ SSRF — `idx/views/search-management.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/idx/views/search-management.php
+++ b/idx/views/search-management.php
@@ -180 +180 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_request( $api_url, $args );
```

### ⚫ XSS — `add-ons/agents/includes/views/edit-tax.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/agents/includes/views/edit-tax.php
+++ b/add-ons/agents/includes/views/edit-tax.php
@@ -20 +20 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" value="<?php echo esc_html( $_REQUEST['id'] ); ?>" size="40" disabled="disabled" />
```

### ⚫ XSS — `add-ons/agents/includes/views/edit-tax.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/agents/includes/views/edit-tax.php
+++ b/add-ons/agents/includes/views/edit-tax.php
@@ -21 +21 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="impress_agents_taxonomy[id]" id="impress_agents_taxonomy[id]" type="hidden" value="<?php echo esc_html( $_REQUEST['id'] ); ?>" size="40" />
```

### ⚫ XSS — `add-ons/agents/includes/views/edit-tax.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/agents/includes/views/edit-tax.php
+++ b/add-ons/agents/includes/views/edit-tax.php
@@ -27 +27 @@
+		// FIX: esc_html( $taxonomy['labels'] )   /* or esc_attr / wp_kses_post depending on context */
 		<td><input name="impress_agents_taxonomy[name]" id="impress_agents_taxonomy[name]" type="text" value="<?php echo esc_html( $taxonomy['labels']['name'] ); ?>" size="40" />
```

### ⚫ XSS — `add-ons/agents/includes/views/edit-tax.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/agents/includes/views/edit-tax.php
+++ b/add-ons/agents/includes/views/edit-tax.php
@@ -33 +33 @@
+		// FIX: esc_html( $taxonomy['labels'] )   /* or esc_attr / wp_kses_post depending on context */
 		<td><input name="impress_agents_taxonomy[singular_name]" id="impress_agents_taxonomy[singular_name]" type="text" value="<?php echo esc_html( $taxonomy['labels']['singular_name'] ); ?>" size="40" />
```

### ⚫ XSS — `add-ons/listings/includes/class-listings.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/class-listings.php
+++ b/add-ons/listings/includes/class-listings.php
@@ -385 +385 @@
+				// FIX: esc_html( $_GET['wp-listings'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post( wp_listings_admin_notice( __( '<strong>Integrate your MLS Listings into WordPress with IDX Broker!</strong> <a href="http://www.idxbroker.com/features/idx-wordpress-plugin">Find out how</a>', 'wp-listings' ), false, 'activate_plugins', ( isset( $_GET['wp-listings'] ) ) ? 'wpl_listing_notice_idx' : 'wpl_notice_idx' ) );
```

### ⚫ XSS — `add-ons/listings/includes/views/edit-tax.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/views/edit-tax.php
+++ b/add-ons/listings/includes/views/edit-tax.php
@@ -20 +20 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" value="<?php echo esc_html( $_REQUEST['id'] ); ?>" size="40" disabled="disabled" />
```

### ⚫ XSS — `add-ons/listings/includes/views/edit-tax.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/views/edit-tax.php
+++ b/add-ons/listings/includes/views/edit-tax.php
@@ -21 +21 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="wp_listings_taxonomy[id]" id="wp_listings_taxonomy[id]" type="hidden" value="<?php echo esc_html( $_REQUEST['id'] ); ?>" size="40" />
```

### ⚫ XSS — `add-ons/listings/includes/views/edit-tax.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/views/edit-tax.php
+++ b/add-ons/listings/includes/views/edit-tax.php
@@ -27 +27 @@
+		// FIX: esc_html( $taxonomy['labels'] )   /* or esc_attr / wp_kses_post depending on context */
 		<td><input name="wp_listings_taxonomy[name]" id="wp_listings_taxonomy[name]" type="text" value="<?php echo esc_html( $taxonomy['labels']['name'] ); ?>" size="40" />
```

### ⚫ XSS — `add-ons/listings/includes/views/edit-tax.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-ons/listings/includes/views/edit-tax.php
+++ b/add-ons/listings/includes/views/edit-tax.php
@@ -33 +33 @@
+		// FIX: esc_html( $taxonomy['labels'] )   /* or esc_attr / wp_kses_post depending on context */
 		<td><input name="wp_listings_taxonomy[singular_name]" id="wp_listings_taxonomy[singular_name]" type="text" value="<?php echo esc_html( $taxonomy['labels']['singular_name'] ); ?>" size="40" />
```

---

```
======================================
Round Summary

Target:          idx-broker-platinum
Version:         3.2.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 21
Root Cause:      <?php echo $wp_listings_taxes; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
