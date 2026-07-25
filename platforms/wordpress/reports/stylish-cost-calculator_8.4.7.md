# Vulnerability Scan Report — `stylish-cost-calculator` v8.4.7

- Generated: 2026-07-25 09:58:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e003990138783f6ab4ecb23c363d0ff58aa2dc9155efb96951ec80030f2c7497`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 30 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/views/coupons.php:145` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -145 +145 @@
+			// FIX: esc_html( $_GET['saved'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="color:green; margin-left:50px;font-size:15px;">' . ( isset( $_GET['saved'] ) && $_GET['saved'] == true ? 'Coupon have been successfully saved' : '' ) . '</div>';
```

### 🟠 XSS — `admin/views/coupons.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -146 +146 @@
+			// FIX: esc_html( $_GET['deleted'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="color:green; margin-left:50px;font-size:15px;">' . ( isset( $_GET['deleted'] ) && $_GET['deleted'] == true ? 'Coupon have been successfully deleted' : '' ) . '</div>';
```

### 🟠 XSS — `admin/views/coupons.php:156` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -156 +156 @@
+			// FIX: esc_html( $_GET['saved'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="color:green; margin-left:50px">' . ( isset( $_GET['saved'] ) && $_GET['saved'] == true ? 'Coupon have been successfully saved' : '' ) . '</div>';
```

### 🟠 XSS — `admin/views/coupons.php:157` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -157 +157 @@
+			// FIX: esc_html( $_GET['deleted'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="color:orange; margin-left:50px">' . ( isset( $_GET['deleted'] ) && $_GET['deleted'] == true ? 'Coupon have been successfully deleted' : '' ) . '</div>';
```

### 🟠 XSS — `admin/views/coupons.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -268 +268 @@
+// FIX: esc_html( $coupon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" id="coupon_id" value="' . ( isset( $coupon ) && isset( $coupon->id ) ? $coupon->id : '0' ) . '">';
```

### 🟠 XSS — `admin/views/coupons.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -273 +273 @@
+		// FIX: esc_html( $_GET['success'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div style="color:green">' . ( isset( $_GET['success'] ) && $_GET['success'] == true ? 'Coupon have been successfully saved' : '' ) . '</div>';
```

### 🟠 XSS — `admin/views/coupons.php:274` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -274 +274 @@
+		// FIX: esc_html( $_GET['deleted'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div style="color:orange; margin-left:10px">' . ( isset( $_GET['deleted'] ) && $_GET['deleted'] == true ? 'Coupon have been successfully deleted' : '' ) . '</div>';
```

### 🟡 XSS — `admin/views/coupons.php:228` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -228 +228 @@
+// FIX: esc_html( $coupon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input min="0" max="100" style="height:40px;border:2px solid #e8e8e8" type="number" step="0.01" class="form-control" id="coupon_discountpercentage" value="' . ( isset( $coupon ) && isset( $coupon->discountpercentage ) && $coupon->discountpercentage != -1.0 ? floatval( $coupon->discountpercentage ) : '' ) . '">';
```

### 🟡 XSS — `admin/views/coupons.php:239` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -239 +239 @@
+// FIX: esc_html( $coupon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="number" style="height:40px;border:2px solid #e8e8e8" min=0 class="form-control" id="coupon_discountvalue" value="' . ( isset( $coupon ) && isset( $coupon->discountvalue ) && $coupon->discountvalue != -1.0 ? floatval( $coupon->discountvalue ) : '' ) . '">';
```

### 🟡 XSS — `admin/views/coupons.php:252` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -252 +252 @@
+// FIX: esc_html( $coupon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="number" style="height:40px;border:2px solid #e8e8e8" min=0 class="form-control" id="coupon_minspend" value="' . ( isset( $coupon ) && isset( $coupon->minspend ) && $coupon->minspend != -1.0 ? floatval( $coupon->minspend ) : '' ) . '">';
```

### 🟡 XSS — `admin/views/coupons.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/coupons.php
+++ b/admin/views/coupons.php
@@ -263 +263 @@
+// FIX: esc_html( $coupon )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="number" style="height:40px;border:2px solid #e8e8e8" min=0 class="form-control" id="coupon_maxspend" value="' . ( isset( $coupon ) && isset( $coupon->maxspend ) && $coupon->maxspend != -1.0 ? floatval( $coupon->maxspend ) : '' ) . '">';
```

### 🟡 LFI — `stylish-cost-ajax.php:1296` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -1296 +1296 @@
+// FIX: use an allowlist; validate_file($json1) and restrict to a known base dir
 $json1        = json_decode( file_get_contents( __DIR__ . '/assets/templates/' . $data_example . '.json' ), true );
```

### 🟡 LFI — `stylish-cost-ajax.php:3694` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -3694 +3694 @@
+// FIX: use an allowlist; validate_file($icons) and restrict to a known base dir
 $icons = json_decode( file_get_contents( $icon_file ), true );
```

### 🔵 LFI — `admin/controllers/support-controller.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/controllers/support-controller.php
+++ b/admin/controllers/support-controller.php
@@ -77 +77 @@
+                // FIX: use an allowlist; validate_file($upload) and restrict to a known base dir
                 $upload = wp_upload_bits($name, null, file_get_contents($tmp_name));
```

### ⚪ XSS — `admin/views/adminHeader.php:853` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/adminHeader.php
+++ b/admin/views/adminHeader.php
@@ -853 +853 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="javascript:void()" data-setting-tooltip-type="quote-screen-tt" class="scc-nav-link scc-nav-link-disabled use-tooltip use-premium-tooltip <?php echo (isset($_REQUEST['page']) && $_REQUEST['page'] === 'scc-quote-management-screen') ? 'active' : ''; ?>" onclick="event.preventDefault();" aria-disabled="true">
```

### ⚪ XSS — `admin/views/adminHeader.php:1063` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/adminHeader.php
+++ b/admin/views/adminHeader.php
@@ -1063 +1063 @@
+						// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="javascript:void()" class="scc-coupon-codes-dropdown scc-nav-link scc-nav-link-disabled use-premium-tooltip scc-premium-badge <?php echo ( isset( $_REQUEST['page'] ) && $_REQUEST['page'] === 'scc-coupons-management' ) ? 'active' : ''; ?>" onclick="event.preventDefault();" aria-disabled="true"><span class="scc-icn-wrapper">
```

### ⚪ XSS — `admin/views/editCalcualtor.php:173` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/editCalcualtor.php
+++ b/admin/views/editCalcualtor.php
@@ -173 +173 @@
+		// FIX: esc_html( $_GET['new'] )   /* or esc_attr / wp_kses_post depending on context */
 		var isNewCalculator = "<?php echo ( isset( $_GET['new'] ) ) ? 1 : 0; ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sccUpdateUrlStats`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. unauth-ajax handler sccUpdateUrlStats() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['calculator-front-page'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccCalculatorOp`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_calculator_op() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sscLoadExample`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ssc_loadExample() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccAddElementSlider`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_addElementSlider() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccDelSection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_delSection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpSection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_upSection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccDelSubsection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_delSubsection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccDelElement`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_delElement() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccDelElementItem`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_delElementItem() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpElement`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_upElement() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpElementOrder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax sccUpElementOrder() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpElementItemSwichoption`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_upElementItemSwichoption() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpElementItemSlider`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_upElementItemSlider() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccSaveForm`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_saveFormNameSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccGlobalSettings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_globalSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccMigrateAuto2`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_migrateAuto2() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpdateSectionOrder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_updateSectionOrder() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_update_value_6_by_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax update_value_6_by_id() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccPDFSettings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax sccPDFSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_get_debug_items`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax get_debug_items() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_update_slider_ranges`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax update_slider_ranges() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_set_telemetry_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_set_telemetry_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_skip_premium_demo_modal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax skip_premium_demo_modal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_ai_wizard_add_elements`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_ai_wizard_add_elements() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_ai_wizard_add_calculator_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_ai_wizard_add_calculator_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_sync_wizard_suggestions_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax sync_wizard_suggestions_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_skip_welcome_modal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax skip_welcome_modal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_get_woocommerce_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax scc_get_woocommerce_products() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `stylish-cost-ajax.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sccUpdateUrlStats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax sccUpdateUrlStats() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `cron/notifications.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scc_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `stylish-cost-ajax.php:1246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -1246 +1246 @@
+                // FIX: use an allowlist; validate_file($input_args) and restrict to a known base dir
                 $input_args              = file_get_contents( 'php://input' );
```

### ⚫ LFI — `stylish-cost-ajax.php:2023` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2023 +2023 @@
+        // FIX: use an allowlist; validate_file($incoming_data) and restrict to a known base dir
         $incoming_data       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `stylish-cost-ajax.php:2589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2589 +2589 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `stylish-cost-ajax.php:2661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2661 +2661 @@
+        // FIX: use an allowlist; validate_file($new_range) and restrict to a known base dir
         $new_range = json_decode( file_get_contents( 'php://input' ), 1 );
```

### ⚫ LFI — `stylish-cost-ajax.php:2741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2741 +2741 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `stylish-cost-ajax.php:2910` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2910 +2910 @@
+            // FIX: use an allowlist; validate_file($wizard_suggestions_state) and restrict to a known base dir
             $wizard_suggestions_state = sanitize_text_or_array_field( file_get_contents( 'php://input' ) );
```

### ⚫ XSS — `admin/views/adminHeader.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/adminHeader.php
+++ b/admin/views/adminHeader.php
@@ -841 +841 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'admin.php?page=scc-list-all-calculator-forms' ) ); ?>" class="scc-nav-link <?php echo (isset($_REQUEST['page']) && $_REQUEST['page'] === 'scc-list-all-calculator-forms') ? 'active' : ''; ?>">
```

### ⚫ XSS — `admin/views/adminHeader.php:865` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/adminHeader.php
+++ b/admin/views/adminHeader.php
@@ -865 +865 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'admin.php?page=scc-global-settings' ) ); ?>" class="scc-nav-link <?php echo (isset($_REQUEST['page']) && $_REQUEST['page'] === 'scc-global-settings') ? 'active' : ''; ?>">
```

### ⚫ XSS — `admin/views/adminHeader.php:1059` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/adminHeader.php
+++ b/admin/views/adminHeader.php
@@ -1059 +1059 @@
+						// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="scc-coupon-codes-dropdown <?php echo ( isset( $_REQUEST['page'] ) && $_REQUEST['page'] === 'scc-coupons-management' ) ? 'active' : ''; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=scc-coupons-management' ) ); ?>"><span class="scc-icn-wrapper">
```

### ⚫ XSS — `admin/views/calculatorQuotes.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/calculatorQuotes.php
+++ b/admin/views/calculatorQuotes.php
@@ -86 +86 @@
+						// FIX: esc_html( $_GET["id"] )   /* or esc_attr / wp_kses_post depending on context */
 						font-size: 15px;letter-spacing: 0.5px;" href="<?php echo esc_url( admin_url( "admin.php?page=scc_edit_items&id_form={$_GET["id"]}" ) ); ?> ">Edit Calculator</a>
```

### ⚫ XSS — `stylish-cost-ajax.php:2500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/stylish-cost-ajax.php
+++ b/stylish-cost-ajax.php
@@ -2500 +2500 @@
+        // FIX: esc_html( $_GET['id_form'] )   /* or esc_attr / wp_kses_post depending on context */
         echo do_shortcode( "[scc_calculator type=' text' idvalue='" . intval( $_GET['id_form'] ) . "' ]" );
```

---

```
======================================
Round Summary

Target:          stylish-cost-calculator
Version:         8.4.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      47  FalsePositives(x-verified): 11
Root Cause:      echo '<div style="color:green; margin-left:50px;font-size:15px;">' . ( isset( $_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
