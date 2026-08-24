# Vulnerability Scan Report — `simple-points-and-rewards` v2.1.0

- Generated: 2026-08-24 00:57:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `884f9fb928453562d3cf5d48d51d8b95c78f58b1170f452461f12b840c42d4a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/admin/tables/customer-points-table.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tables/customer-points-table.php
+++ b/includes/admin/tables/customer-points-table.php
@@ -151 +151 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $prepared_sql );
```

### 🟡 SQLI — `includes/admin/tables/referrals-table.php:280` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tables/referrals-table.php
+++ b/includes/admin/tables/referrals-table.php
@@ -280 +280 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( call_user_func_array( array( $wpdb, 'prepare' ), $delete_args ) );
```

### 🔵 LFI — `includes/admin/settings/settings-import-export.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/settings-import-export.php
+++ b/includes/admin/settings/settings-import-export.php
@@ -220 +220 @@
+	// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 	$contents = file_get_contents( $file['tmp_name'] );
```

### 🔵 RCE — `includes/admin/tables/referrals-table.php:267` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tables/referrals-table.php
+++ b/includes/admin/tables/referrals-table.php
@@ -267 +267 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $raw_ids ) + allowlist
 				$raw_ids = call_user_func( 'wp_unslash', $raw_ids );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions-redeem-action.php:153` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:spar_apply_voucher_to_cart`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler spar_handle_apply_voucher_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spar_apply_voucher'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions-redeem-action.php:152` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spar_apply_voucher_to_cart`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax spar_handle_apply_voucher_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/admin/tables/referrals-table.php:136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data_sql reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/tables/customer-points-table.php:195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=spar_last_active, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions-myaccount.php:475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=spar_last_active, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions-myaccount.php:486` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=spar_last_active, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/links/functions-referral-links.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=spar_referral_code, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/migration/migration.php:754` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=coupon_amount, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/frontend/cart-checkout.php:2937` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler spar_ajax_redeem_reward_cart is [PUBLIC | HIGH] with guard=spar_redeem_reward and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/functions-redeem-action.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler spar_handle_redeem_request is [PUBLIC | HIGH] with guard=spar_redeem_reward and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/functions-admin.php:2153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions-admin.php
+++ b/includes/functions-admin.php
@@ -2153 +2153 @@
+        // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
         $raw_input = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/admin/pages/referrals-page.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/referrals-page.php
+++ b/includes/admin/pages/referrals-page.php
@@ -53 +53 @@
+					// FIX: esc_html( $_REQUEST['referrer'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="referrer" placeholder="<?php esc_attr_e( 'ID, name, or email', 'simple-points-and-rewards' ); ?>" value="<?php echo isset( $_REQUEST['referrer'] ) ? esc_attr( wp_unslash( $_REQUEST['referrer'] ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/admin/pages/referrals-page.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/referrals-page.php
+++ b/includes/admin/pages/referrals-page.php
@@ -57 +57 @@
+					// FIX: esc_html( $_REQUEST['customer'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="customer" placeholder="<?php esc_attr_e( 'ID, name, or email', 'simple-points-and-rewards' ); ?>" value="<?php echo isset( $_REQUEST['customer'] ) ? esc_attr( wp_unslash( $_REQUEST['customer'] ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/admin/pages/referrals-page.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/referrals-page.php
+++ b/includes/admin/pages/referrals-page.php
@@ -61 +61 @@
+					// FIX: esc_html( $_REQUEST['referring_domain'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="referring_domain" placeholder="example.com" value="<?php echo isset( $_REQUEST['referring_domain'] ) ? esc_attr( wp_unslash( $_REQUEST['referring_domain'] ) ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          simple-points-and-rewards
Version:         2.1.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 4
Root Cause:      $results = $wpdb->get_results( $prepared_sql );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
