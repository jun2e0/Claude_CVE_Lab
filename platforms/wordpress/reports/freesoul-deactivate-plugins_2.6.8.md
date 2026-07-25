# Vulnerability Scan Report — `freesoul-deactivate-plugins` v2.6.8

- Generated: 2026-07-25 05:15:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8117e0950193be9388ffb25e83ec8a6c375ffd43abb51dc0373724042cd9eca7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 14 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/classes/abstracts/class-eos-fdp-matrix-page.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/abstracts/class-eos-fdp-matrix-page.php
+++ b/admin/classes/abstracts/class-eos-fdp-matrix-page.php
@@ -100 +100 @@
+				  // FIX: esc_html( $_GET['int_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 				  <th class="eos-dp-name-th"<?php echo isset( $_GET['int_plugin'] ) && dirname( $p ) === $_GET['int_plugin'] ? ' style="display:none"' : ''; ?>>
```

### 🟠 XSS — `admin/classes/class-fdp-post-types.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-post-types.php
+++ b/admin/classes/class-fdp-post-types.php
@@ -45 +45 @@
+					// FIX: esc_html( $_GET['eos_dp_post_type'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo isset( $_GET['eos_dp_post_type'] ) && $post_type === $_GET['eos_dp_post_type'] ? ' fdp-from-single-page' : '';
```

### 🟠 XSS — `admin/classes/class-fdp-terms-archives.php:209` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-terms-archives.php
+++ b/admin/classes/class-fdp-terms-archives.php
@@ -209 +209 @@
+					// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 					echo 1 === $row && ( ! isset( $_GET['l'] ) || 'all' === $_GET['l'] ) ? ' fdp-all-archives-row' : '';
```

### 🟠 XSS — `admin/classes/class-fdp-terms-archives.php:210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-terms-archives.php
+++ b/admin/classes/class-fdp-terms-archives.php
@@ -210 +210 @@
+					// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 					echo 1 === $row && defined( 'FDP_SKIP_DB_FOR_ARCHIVES' ) && FDP_SKIP_DB_FOR_ARCHIVES && ( ! isset( $_GET['l'] ) || 'all' === $_GET['l'] ) ? ' eos-no-events' : '';
```

### 🟠 XSS — `admin/templates/partials/eos-dp-table-head.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/templates/partials/eos-dp-table-head.php
+++ b/admin/templates/partials/eos-dp-table-head.php
@@ -47 +47 @@
+				// FIX: esc_html( $_GET['int_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 				<th class="eos-dp-name-th"<?php echo isset( $_GET['int_plugin'] ) && dirname( $p ) === $_GET['int_plugin'] ? ' style="display:none"' : ''; ?>>
```

### 🟡 LFI — `admin/eos-dp-ajax.php:512` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-ajax.php
+++ b/admin/eos-dp-ajax.php
@@ -512 +512 @@
+// FIX: use an allowlist; validate_file($plugin) and restrict to a known base dir
 require_once EOS_DP_PLUGIN_DIR . '/inc/plugin-dependents/' . dirname( $plugin ) . '.php';
```

### 🟡 LFI — `admin/eos-dp-ajax.php:694` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-ajax.php
+++ b/admin/eos-dp-ajax.php
@@ -694 +694 @@
+// FIX: use an allowlist; validate_file($plugin) and restrict to a known base dir
 require_once EOS_DP_PLUGIN_DIR . '/inc/plugin-dependents/' . dirname( $plugin ) . '.php';
```

### 🟡 LFI — `admin/eos-dp-ajax.php:1238` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-ajax.php
+++ b/admin/eos-dp-ajax.php
@@ -1238 +1238 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 require_once $file;
```

### 🟡 DESERIALIZE — `inc/fdp-woocommerce.php:430` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/fdp-woocommerce.php
+++ b/inc/fdp-woocommerce.php
@@ -430 +430 @@
+// FIX: json_decode($session_data) OR unserialize($session_data, ['allowed_classes' => false])
 $session_data = maybe_unserialize( $session_raw );
```

### 🟡 XSS — `inc/fdp-woocommerce.php:482` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/fdp-woocommerce.php
+++ b/inc/fdp-woocommerce.php
@@ -482 +482 @@
+// FIX: esc_html( $total_count )   /* or esc_attr / wp_kses_post depending on context */
 <span class="badge"><?php echo $total_count; ?></span>
```

### 🟡 XSS — `inc/fdp-woocommerce.php:488` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/fdp-woocommerce.php
+++ b/inc/fdp-woocommerce.php
@@ -488 +488 @@
+// FIX: esc_html( $cart_items_html )   /* or esc_attr / wp_kses_post depending on context */
 <ul><?php echo $cart_items_html; ?></ul>
```

### 🟢 XSS — `admin/fdp-admin.php:1186` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/fdp-admin.php
+++ b/admin/fdp-admin.php
@@ -1186 +1186 @@
+// FIX: esc_html( $toplevel_menu )   /* or esc_attr / wp_kses_post depending on context */
 <input id="fdp_admin_menu" name="fdp_admin_menu" type="checkbox" value="true"<?php echo $toplevel_menu ? ' checked' : ''; ?> />
```

### 🟢 XSS — `inc/fdp-main.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/fdp-main.php
+++ b/inc/fdp-main.php
@@ -103 +103 @@
+// FIX: esc_html( $menu_item )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $menu_item; //phpcs:ignore WordPress.Security.EscapeOutput -- No need to escape an hardcoded value. ?>
```

### 🔵 XSS — `admin/fdp-admin.php:1195` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/fdp-admin.php
+++ b/admin/fdp-admin.php
@@ -1195 +1195 @@
+				 // FIX: esc_html( $fdp_metabox )   /* or esc_attr / wp_kses_post depending on context */
 				 <input id="fdp_metabox" name="fdp_metabox" type="checkbox" value="true"<?php echo $fdp_metabox ? ' checked' : ''; ?> />
```

### 🔵 XSS — `admin/fdp-admin.php:1204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/fdp-admin.php
+++ b/admin/fdp-admin.php
@@ -1204 +1204 @@
+				 // FIX: esc_html( $fdp_csp )   /* or esc_attr / wp_kses_post depending on context */
 				 <input id="fdp_csp" name="fdp_csp" type="checkbox" value="true"<?php echo $fdp_csp ? ' checked' : ''; ?> />
```

### ⚪ XSS — `admin/templates/partials/nav-menu-items/menu-item-device.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/partials/nav-menu-items/menu-item-device.php
+++ b/admin/templates/partials/nav-menu-items/menu-item-device.php
@@ -14 +14 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $_GET['page'] === 'eos_dp_desktop' ? ' eos-active' : '';
```

### ⚪ XSS — `admin/templates/partials/nav-menu-items/menu-item-singles.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/templates/partials/nav-menu-items/menu-item-singles.php
+++ b/admin/templates/partials/nav-menu-items/menu-item-singles.php
@@ -38 +38 @@
+		// FIX: esc_html( $_GET['eos_dp_relevant_pages'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="eos-dp-sub-sub-menu<?php echo isset( $_GET['eos_dp_relevant_pages'] ) && 'true' === $_GET['eos_dp_relevant_pages'] ? ' eos-active' : ''; ?>"><a href="
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax eos_dp_save_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_archives_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_archives_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:132` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_post_type_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_post_type_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:157` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_url_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_url_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_one_col_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_one_col_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:223` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_admin_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_admin_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:255` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_one_place_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_one_place_save() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:270` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_integration_actions_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_integration_actions_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:300` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_save_firing_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_save_firing_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:1257` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_export_plugins_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_export_plugins_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:1388` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_code_profiler_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_code_profiler_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:1692` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:1715` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_move_option_to_filesystem`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax eos_dp_move_option_to_filesystem() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/eos-dp-ajax.php:1748` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_dp_filesystem_db`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_dp_filesystem_db() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/eos-dp-ajax.php:999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-ajax.php
+++ b/admin/eos-dp-ajax.php
@@ -999 +999 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( esc_url( $url ), eos_dp_user_headers( array( 'sslverify' => false ), true ) );
```

### ⚫ SSRF — `admin/eos-dp-ajax.php:1637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-ajax.php
+++ b/admin/eos-dp-ajax.php
@@ -1637 +1637 @@
+// FIX: wp_http_validate_url( $req ) + host allowlist before the request
 $req  = wp_remote_post( $endpoint, $args );
```

### ⚫ LFI — `mu-plugins/eos-deactivate-plugins.php:3063` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/mu-plugins/eos-deactivate-plugins.php
+++ b/mu-plugins/eos-deactivate-plugins.php
@@ -3063 +3063 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = file_get_contents( 'php://input' );
```

### ⚫ XSS — `admin/classes/class-fdp-frontend-singles.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-frontend-singles.php
+++ b/admin/classes/class-fdp-frontend-singles.php
@@ -227 +227 @@
+			// FIX: esc_html( $_GET['eos_post_title'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( esc_html__( 'Results for %s', 'freesoul-deactivate-plugins' ), esc_html( sanitize_text_field( $_GET['eos_post_title'] ) ) ); ?></h2>
```

### ⚫ XSS — `admin/classes/class-fdp-frontend-singles.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-frontend-singles.php
+++ b/admin/classes/class-fdp-frontend-singles.php
@@ -360 +360 @@
+						// FIX: esc_html( $_REQUEST['device'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="all"<?php echo isset( $_REQUEST['device'] ) && strtolower( sanitize_text_field( $_REQUEST['device'] ) ) === 'all' ? ' selected' : ''; ?>><?php esc_html_e( 'All devices', 'freesoul-deactivate-plugins' ); ?></option>
```

### ⚫ XSS — `admin/classes/class-fdp-frontend-singles.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-frontend-singles.php
+++ b/admin/classes/class-fdp-frontend-singles.php
@@ -361 +361 @@
+						// FIX: esc_html( $_REQUEST['device'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="desktop"<?php echo isset( $_REQUEST['device'] ) && strtolower( sanitize_text_field( $_REQUEST['device'] ) ) === 'desktop' ? ' selected' : ''; ?>><?php esc_html_e( 'Desktop devices', 'freesoul-deactivate-plugins' ); ?></option>
```

### ⚫ XSS — `admin/classes/class-fdp-frontend-singles.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-frontend-singles.php
+++ b/admin/classes/class-fdp-frontend-singles.php
@@ -362 +362 @@
+						// FIX: esc_html( $_REQUEST['device'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="mobile"<?php echo isset( $_REQUEST['device'] ) && strtolower( sanitize_text_field( $_REQUEST['device'] ) ) === 'mobile' ? ' selected' : ''; ?>><?php esc_html_e( 'Mobile devices', 'freesoul-deactivate-plugins' ); ?></option>
```

### ⚫ XSS — `admin/classes/class-fdp-post-types.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-post-types.php
+++ b/admin/classes/class-fdp-post-types.php
@@ -48 +48 @@
+					// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 					" data-post-type="<?php echo esc_attr( $post_type ); ?>" data-row_id="<?php echo esc_attr( $post_type ); ?>">
```

### ⚫ XSS — `admin/classes/class-fdp-post-types.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-post-types.php
+++ b/admin/classes/class-fdp-post-types.php
@@ -68 +68 @@
+			  // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 			  <a class="eos-dp-to-singles fdp-has-tooltip" style="padding:0 10px;border:1px solid #fff !important" href="<?php echo esc_url( add_query_arg( 'eos_dp_post_type', $post_type, admin_url( 'admin.php?page=eos_dp_menu' ) ) ); ?>"><span class="dashicons dashicons-admin-generic"></span><span style="position:relative;top:6px"><?php esc_html_e( 'Singles', 'freesoul-deactivate-plugins' ); ?></span>
```

### ⚫ XSS — `admin/classes/class-fdp-post-types.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-post-types.php
+++ b/admin/classes/class-fdp-post-types.php
@@ -95 +95 @@
+			  // FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 			  <input class="eos-dp-row-<?php echo esc_attr( $row ); ?> eos-dp-col-<?php echo esc_attr( $k + 1 ); ?> eos-dp-col-<?php echo esc_attr( $k + 1 ) . '-' . esc_attr( $post_type ); ?>" type="checkbox"<?php echo $active ? ' checked' : ''; ?> />
```

### ⚫ XSS — `admin/classes/class-fdp-terms-archives.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-terms-archives.php
+++ b/admin/classes/class-fdp-terms-archives.php
@@ -211 +211 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					?>" data-url="<?php echo esc_attr( str_replace( $this->home_url, '', $archive_url ) ); ?>" data-post-type="<?php echo isset( $term->name ) ? esc_attr( $term->name ) : 'unkown'; ?>" data-tax="<?php echo esc_attr( $this->tax->name ); ?>" data-href="<?php echo 1 === $row && ( ! isset( $_GET['l'] ) || 'all' === $_GET['l'] ) ? esc_attr( $all_archives->slug ) : esc_url( $archive_url ); ?>">
```

### ⚫ XSS — `admin/classes/class-fdp-terms-archives.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-fdp-terms-archives.php
+++ b/admin/classes/class-fdp-terms-archives.php
@@ -219 +219 @@
+					// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 					echo 1 === $row && ( ! isset( $_GET['l'] ) || 'all' === $_GET['l'] ) ? esc_html( $this->all_archives_name ) : sprintf( esc_html__( '%s Archive', 'freesoul-deactivate-plugins' ), esc_html( $labels_name ) );
```

### ⚫ XSS — `admin/eos-dp-helper.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-helper.php
+++ b/admin/eos-dp-helper.php
@@ -302 +302 @@
+		// FIX: esc_html( $_GET['open-notification'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo 'document.getElementById("' . esc_attr( $_GET['open-notification'] ) . '").className=document.getElementById("' . esc_js( esc_attr( $_GET['open-notification'] ) ) . '").className.replace("eos-hidden","eos-auto-shown");'; // phpcs:ignore WordPress.Security.NonceVerification -- No nonce needed here.
```

### ⚫ XSS — `admin/eos-dp-helper.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-helper.php
+++ b/admin/eos-dp-helper.php
@@ -734 +734 @@
+			// FIX: esc_html( $_GET['plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a target="_blank" rel="noopener" href="https://plugintests.com/plugins/<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['plugin'] ) ) ); // @codingStandardsIgnoreLine. ?>/latest"><img src="https://plugintests.com/plugins/<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['plugin'] ) ) ); // @codingStandardsIgnoreLine. ?>/php-badge.svg"></a>
```

### ⚫ XSS — `admin/eos-dp-helper.php:737` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/eos-dp-helper.php
+++ b/admin/eos-dp-helper.php
@@ -737 +737 @@
+			// FIX: esc_html( $_GET['plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="button" target="_blank" rel="noopener" href="https://plugintests.com/plugins/<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['plugin'] ) ) ); // @codingStandardsIgnoreLine. ?>/latest"><?php esc_html_e( 'View the latest plugin test results', 'freesoul-deactivate-plugins' ); ?></a>
```

---

```
======================================
Round Summary

Target:          freesoul-deactivate-plugins
Version:         2.6.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      31  FalsePositives(x-verified): 15
Root Cause:      <th class="eos-dp-name-th"<?php echo isset( $_GET['int_plugin'] ) && dirname( $p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
