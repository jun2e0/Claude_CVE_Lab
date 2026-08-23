# Vulnerability Scan Report — `live-carts-for-woocommerce` v1.3.1

- Generated: 2026-08-23 10:18:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2219e1bfc832066c8994611721f01d9a805b122e130f027153ee3dcc23022eb6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/berrypress-admin-framework/Page.php:128` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/berrypress-admin-framework/Page.php
+++ b/includes/berrypress-admin-framework/Page.php
@@ -128 +128 @@
+            // FIX: esc_html( $sidebar_collapsed )   /* or esc_attr / wp_kses_post depending on context */
             <aside id="berrypress-sidebar" class="berrypress-sidebar<?php echo $sidebar_collapsed ? ' collapsed' : ''; ?>">
```

### 🔵 OPTIONS_WRITE — `live-carts-for-woocommerce.php:196` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/live-carts-for-woocommerce.php
+++ b/live-carts-for-woocommerce.php
@@ -196 +196 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('phplugins_carts_debug_level', $level, false);
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin-list.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-list.php
+++ b/includes/admin-list.php
@@ -326 +326 @@
+	    // FIX: esc_html( $input_id )   /* or esc_attr / wp_kses_post depending on context */
 	    echo '<input type="search" id="' . esc_attr( $input_id ) . '" class="berrypress-search-input" name="s" placeholder="' . esc_attr( $text ) . '" value="' . esc_attr( sanitize_text_field(wp_unslash($_REQUEST['s'] ?? '')) ) . '" />';
```

### ⚫ SQLI — `includes/admin-page.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-page.php
+++ b/includes/admin-page.php
@@ -22 +22 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 			$this->cartData = $wpdb->get_row( $wpdb->prepare( 'SELECT c.*, cc.contents_id, cc.ts FROM ' . $wpdb->prefix . 'phplugins_carts c LEFT JOIN ' . $wpdb->prefix . 'phplugins_cart_contents cc ON c.cart_id = cc.cart_id WHERE c.cart_id=%d AND type LIKE %s AND archived=0 ORDER BY cc.contents_id DESC LIMIT 1', (int) $_GET['cart_id'], $this->isListView() ? $wpdb->esc_like( ShopperLists::TYPE_LIST_PREFIX ) . '%' : ShopperLists::TYPE_CART) );
```

### ⚫ XSS — `includes/admin-page.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-page.php
+++ b/includes/admin-page.php
@@ -143 +143 @@
+                    // FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="status" value="<?php echo esc_attr( sanitize_key( wp_unslash( $_REQUEST['status'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- preserve list filters for bulk actions ?>">
```

### ⚫ XSS — `includes/admin-page.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-page.php
+++ b/includes/admin-page.php
@@ -149 +149 @@
+                    // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="s" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- preserve list filters for bulk actions ?>">
```

### ⚫ XSS — `includes/admin-page.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-page.php
+++ b/includes/admin-page.php
@@ -155 +155 @@
+                    // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="paged" value="<?php echo (int) max( 1, (int) $_REQUEST['paged'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- preserve list filters for bulk actions ?>">
```

### ⚫ PATH_TRAVERSAL — `live-carts-for-woocommerce.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/live-carts-for-woocommerce.php
+++ b/live-carts-for-woocommerce.php
@@ -288 +288 @@
+			// FIX: sanitize_file_name( basename( $logPath ) ) + base-dir containment check
 			file_put_contents($logPath, wp_date('c')."\t".self::VERSION."\t[".$level."]\t".add_query_arg([])."\t".basename($file).':'.$line."\t".$message."\n", FILE_APPEND);
```

---

```
======================================
Round Summary

Target:          live-carts-for-woocommerce
Version:         1.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      <aside id="berrypress-sidebar" class="berrypress-sidebar<?php echo $sidebar_coll
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
