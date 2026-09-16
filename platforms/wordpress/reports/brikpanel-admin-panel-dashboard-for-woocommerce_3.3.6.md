# Vulnerability Scan Report — `brikpanel-admin-panel-dashboard-for-woocommerce` v3.3.6

- Generated: 2026-09-16 05:56:35Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `702ecc7a1e562bda4cf79571f1ce14dafac15ab6073353091f96813c97fb51c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🔶 axis_review | 5 |
| 🟣 authz_review | 8 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `front-end/cart-abandonment/brikpanel-cart-abandonment.php:4544` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/cart-abandonment/brikpanel-cart-abandonment.php
+++ b/front-end/cart-abandonment/brikpanel-cart-abandonment.php
@@ -4544 +4544 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'brikpanel_cartab_popup_enabled', $enable ? 'yes' : 'no' );
```

### 🟠 OPTIONS_WRITE — `front-end/expenses/brikpanel-expenses.php:114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/expenses/brikpanel-expenses.php
+++ b/front-end/expenses/brikpanel-expenses.php
@@ -114 +114 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $option, $enabled ? 'yes' : 'no' );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:762` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -762 +762 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Order_Sync::OPT_ENABLED,    $this->yes_no( $_POST['enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:763` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -763 +763 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Order_Sync::OPT_REALTIME,   $this->yes_no( $_POST['realtime'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:797` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -797 +797 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Order_Sync::OPT_PULL_ENABLED, $this->yes_no( $_POST['pull_enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:846` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -846 +846 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Products_Sync::OPT_ENABLED, $this->yes_no( $_POST['enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:849` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -849 +849 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Products_Sync::OPT_PULL_ENABLED, $this->yes_no( $_POST['pull_enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:878` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -878 +878 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Reports_Sync::OPT_ENABLED, $this->yes_no( $_POST['enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:888` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -888 +888 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Customers_Sync::OPT_ENABLED, $this->yes_no( $_POST['enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:894` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -894 +894 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Expenses_Sync::OPT_ENABLED, $this->yes_no( $_POST['enabled'] ?? '' ), false );
```

### 🟠 OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:897` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -897 +897 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Expenses_Sync::OPT_PULL_ENABLED, $this->yes_no( $_POST['pull_enabled'] ?? '' ), false );
```

### 🔵 OPTIONS_WRITE — `front-end/appearance/brikpanel-appearance.php:873` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/front-end/appearance/brikpanel-appearance.php
+++ b/front-end/appearance/brikpanel-appearance.php
@@ -873 +873 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'brikpanel_custom_css', brikpanel_appearance_sanitize_custom_css( $raw ) );
```

### 🔵 LFI — `front-end/import-export/brikpanel-import-export.php:373` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/import-export/brikpanel-import-export.php
+++ b/front-end/import-export/brikpanel-import-export.php
@@ -373 +373 @@
+	// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 	$contents = file_get_contents( $tmp );
```

### 🔵 OPTIONS_WRITE — `front-end/master-switch/brikpanel-master-switch.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/master-switch/brikpanel-master-switch.php
+++ b/front-end/master-switch/brikpanel-master-switch.php
@@ -177 +177 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( BRIKPANEL_MASTER_OPT, $enable ? 'yes' : 'no' );
```

### 🔵 XSS — `front-end/orders/brikpanel-order-merge.php:1261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/orders/brikpanel-order-merge.php
+++ b/front-end/orders/brikpanel-order-merge.php
@@ -1261 +1261 @@
+			// FIX: esc_html( $keep_paid )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<label class="bpm-check"><input type="checkbox" name="bpm_keep_paid" value="1" ' . checked( $keep_paid, true, false ) . ' /> '
```

### 🔵 HEADER_INJECTION — `front-end/segments/brikpanel-segments.php:1034` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/segments/brikpanel-segments.php
+++ b/front-end/segments/brikpanel-segments.php
@@ -1034 +1034 @@
+		// FIX: strip CR/LF and sanitize before header( $tab )
 		header( 'Content-Disposition: attachment; filename="brikpanel-segments-' . $tab . '-' . gmdate( 'Ymd-His' ) . '.csv"' );
```

### ⚪ OPTIONS_WRITE — `front-end/customer-analytics/brikpanel-customer-analytics.php:872` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/front-end/customer-analytics/brikpanel-customer-analytics.php
+++ b/front-end/customer-analytics/brikpanel-customer-analytics.php
@@ -872 +872 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( BRIKPANEL_EXCLUDED_USERS_OPTION, $user_ids, false );
```

### ⚪ OPTIONS_WRITE — `front-end/customer-analytics/brikpanel-customer-analytics.php:873` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/front-end/customer-analytics/brikpanel-customer-analytics.php
+++ b/front-end/customer-analytics/brikpanel-customer-analytics.php
@@ -873 +873 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( BRIKPANEL_EXCLUDED_ROLES_OPTION, $roles, false );
```

### ⚪ OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:785` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -785 +785 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( Brikpanel_Sheets_Order_Sync::OPT_BULK_STATUSES, $statuses, false );
```

### ⚪ OPTIONS_WRITE — `front-end/google-sheets/class-brikpanel-sheets-settings.php:796` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-settings.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-settings.php
@@ -796 +796 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( Brikpanel_Sheets_Order_Sync::OPT_SHIPPING_METHODS, $ship, false );
```

### 🟣 BROKEN_ACCESS_CONTROL — `front-end/cart-abandonment/brikpanel-cart-abandonment.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_cartab_capture`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_capture() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `front-end/cart-abandonment/brikpanel-cart-abandonment.php:121` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_cartab_popup_update_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_update_popup_email() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `front-end/cart-abandonment/brikpanel-cart-abandonment.php:122` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:brikpanel_cartab_popup_update_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_update_popup_email() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `back-end/conversion-count/brikpanel-conversion-count.php:266` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_visitor_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler brikpanel_visitor_view() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `back-end/conversion-count/brikpanel-product-count.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_product_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler brikpanel_product_view() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['brikpanel_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `back-end/live/brikpanel-live.php:248` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_track_live_visitor`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler brikpanel_track_live_visitor() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `back-end/tracking/brikpanel-unified-tracker.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_unified_track`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler brikpanel_ajax_unified_track() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `back-end/most-count/most-view/brikpanel-most-view.php:166` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:brikpanel_track_page_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler brikpanel_track_page_view() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['brikpanel_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `front-end/cart-abandonment/brikpanel-cart-abandonment.php:4064` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=brikpanel_cartab_popup_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `front-end/products/brikpanel-product-editor.php:1077` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=brikpanel_pe_widescreen)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `front-end/products/brikpanel-product-editor.php:1356` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=brikpanel_pe_wc_tabs_position)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `front-end/products/brikpanel-product-editor.php:1761` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_brikpanel_vendor_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `front-end/products/brikpanel-product-editor.php:2530` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=brikpanel_pe_wc_tabs_position)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `front-end/ad-platforms/class-brikpanel-ads-oauth.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/front-end/ad-platforms/class-brikpanel-ads-oauth.php
+++ b/front-end/ad-platforms/class-brikpanel-ads-oauth.php
@@ -132 +132 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( BRIKPANEL_ADS_PROXY_BASE . '/oauth/start', [
```

### ⚫ SSRF — `front-end/ad-platforms/class-brikpanel-ads-oauth.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/front-end/ad-platforms/class-brikpanel-ads-oauth.php
+++ b/front-end/ad-platforms/class-brikpanel-ads-oauth.php
@@ -175 +175 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post( BRIKPANEL_ADS_PROXY_BASE . '/oauth/revoke', [
```

### ⚫ SSRF — `front-end/ad-platforms/class-brikpanel-ads-oauth.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/front-end/ad-platforms/class-brikpanel-ads-oauth.php
+++ b/front-end/ad-platforms/class-brikpanel-ads-oauth.php
@@ -280 +280 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( BRIKPANEL_ADS_PROXY_BASE . '/oauth/redeem', [
```

### ⚫ SSRF — `front-end/google-sheets/class-brikpanel-sheets-oauth.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/front-end/google-sheets/class-brikpanel-sheets-oauth.php
+++ b/front-end/google-sheets/class-brikpanel-sheets-oauth.php
@@ -188 +188 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( BRIKPANEL_GS_PROXY_BASE . '/oauth/redeem', [
```

### ⚫ XSS — `front-end/products/brikpanel-product-editor.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front-end/products/brikpanel-product-editor.php
+++ b/front-end/products/brikpanel-product-editor.php
@@ -1257 +1257 @@
+                            // FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
                             <li role="option" data-value="<?php echo esc_attr($val); ?>" class="<?php echo $cv_val === $val ? 'is-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          brikpanel-admin-panel-dashboard-for-woocommerce
Version:         3.3.6
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 5
Root Cause:      update_option( 'brikpanel_cartab_popup_enabled', $enable ? 'yes' : 'no' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
