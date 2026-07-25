# Vulnerability Scan Report — `responsive-add-ons` v3.5.3

- Generated: 2026-07-25 16:45:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d4a7cfc4c3d470f06ef6267dccd21e1d02915bff415e6234acc793522bfb6d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/importers/class-responsive-ready-sites-importer.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/importers/class-responsive-ready-sites-importer.php
+++ b/includes/importers/class-responsive-ready-sites-importer.php
@@ -502 +502 @@
+// FIX: use an allowlist; validate_file($forms) and restrict to a known base dir
 $forms = json_decode( file_get_contents( $xml_path['data']['file'] ), true ); //phpcs:ignore
```

### 🟡 XSS — `includes/compatibility/woocommerce/customizer/class-responsive-addons-woocommerce-ext.php:551` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/compatibility/woocommerce/customizer/class-responsive-addons-woocommerce-ext.php
+++ b/includes/compatibility/woocommerce/customizer/class-responsive-addons-woocommerce-ext.php
@@ -551 +551 @@
+// FIX: esc_html( $add_to_cart )   /* or esc_attr / wp_kses_post depending on context */
 echo $add_to_cart; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 SSRF — `includes/importers/class-responsive-ready-sites-importer.php:1616` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importers/class-responsive-ready-sites-importer.php
+++ b/includes/importers/class-responsive-ready-sites-importer.php
@@ -1616 +1616 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-add-ons.php:155` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update-first-time-activation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_first_time_activation_variable() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-add-ons.php:166` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:responsive-pro-enable-woocommerce`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax responsive_pro_enable_woocommerce() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-add-ons.php:167` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:responsive-plus-enable-site-builder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax responsive_plus_enable_site_builder() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/compatibility/woocommerce/customizer/class-responsive-addons-woocommerce-ext.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:responsive_shop_pagination_infinite`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler responsive_shop_pagination_infinite() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['responsive-shop-load-more-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-responsive-add-ons-app-auth.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-responsive-add-ons-app-auth.php
+++ b/includes/class-responsive-add-ons-app-auth.php
@@ -454 +454 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.mixpanel.com/track?ip=1', array(
```

### ⚫ SSRF — `includes/importers/class-responsive-ready-sites-importer.php:1226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importers/class-responsive-ready-sites-importer.php
+++ b/includes/importers/class-responsive-ready-sites-importer.php
@@ -1226 +1226 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.mixpanel.com/track?ip=1', array(
```

### ⚫ SSRF — `includes/importers/class-responsive-ready-sites-importer.php:1464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importers/class-responsive-ready-sites-importer.php
+++ b/includes/importers/class-responsive-ready-sites-importer.php
@@ -1464 +1464 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.mixpanel.com/track?ip=1', array(
```

### ⚫ XSS — `admin/partials/responsive-ready-sites-admin-display.php:834` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/responsive-ready-sites-admin-display.php
+++ b/admin/partials/responsive-ready-sites-admin-display.php
@@ -834 +834 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( home_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ) ); ?>" class="rst-exit-to-dashboard">
```

### ⚫ XSS — `admin/partials/responsive-ready-sites-admin-display.php:903` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/responsive-ready-sites-admin-display.php
+++ b/admin/partials/responsive-ready-sites-admin-display.php
@@ -903 +903 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( home_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ) ); ?>" class="rst-exit-to-dashboard">
```

### ⚫ XSS — `admin/partials/responsive-ready-sites-admin-display.php:1151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/responsive-ready-sites-admin-display.php
+++ b/admin/partials/responsive-ready-sites-admin-display.php
@@ -1151 +1151 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( home_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ) ); ?>" class="rst-exit-to-dashboard">
```

---

```
======================================
Round Summary

Target:          responsive-add-ons
Version:         3.5.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      $forms = json_decode( file_get_contents( $xml_path['data']['file'] ), true ); //
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
