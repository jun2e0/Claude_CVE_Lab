# Vulnerability Scan Report — `waitlist-woocommerce` v2.8.9

- Generated: 2026-07-27 01:38:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9396ec6d189f18918095f6f62101d3b2580fa4a614d5be4c49360b7a35566e01`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-xoo-wl-admin-settings.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-xoo-wl-admin-settings.php
+++ b/admin/class-xoo-wl-admin-settings.php
@@ -326 +326 @@
+			// FIX: esc_html( $_GET['type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo xoo_wl_emails()->emails[ $_GET['type'] ]->preview_email_template( $rows[0]->xoo_wl_id );
```

### 🟣 BROKEN_ACCESS_CONTROL — `xoo-form-fields-fw/admin/class-xoo-aff-fields.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:xoo_aff_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax reset_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/templates/xoo-wl-table-product-users.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-product-users.php
+++ b/admin/templates/xoo-wl-table-product-users.php
@@ -50 +50 @@
+		// FIX: esc_html( $_GET['product'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="product" value="<?php echo esc_attr( $_GET['product'] ); ?>">
```

### ⚫ XSS — `admin/templates/xoo-wl-table-product-users.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-product-users.php
+++ b/admin/templates/xoo-wl-table-product-users.php
@@ -52 +52 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

### ⚫ XSS — `admin/templates/xoo-wl-table-products-list-old.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-products-list-old.php
+++ b/admin/templates/xoo-wl-table-products-list-old.php
@@ -69 +69 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td><span class="xoo-wl-bis-btn xoo-wl-table-btn">Send Email</span> <a href="<?php echo esc_url( $_SERVER['REQUEST_URI'] ).'&product='.$product_id; ?>" class="xoo-wl-vu-btn xoo-wl-table-btn">View Users</span></td>
```

### ⚫ XSS — `admin/templates/xoo-wl-table-products-list.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-products-list.php
+++ b/admin/templates/xoo-wl-table-products-list.php
@@ -69 +69 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td><span class="xoo-wl-bis-btn xoo-wl-table-btn">Send Email</span> <a href="<?php echo esc_url( $_SERVER['REQUEST_URI'] ).'&product='.$product_id; ?>" class="xoo-wl-vu-btn xoo-wl-table-btn">View Users</span></td>
```

### ⚫ XSS — `admin/templates/xoo-wl-table-products.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-products.php
+++ b/admin/templates/xoo-wl-table-products.php
@@ -19 +19 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

### ⚫ XSS — `admin/templates/xoo-wl-table-users.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/xoo-wl-table-users.php
+++ b/admin/templates/xoo-wl-table-users.php
@@ -19 +19 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          waitlist-woocommerce
Version:         2.8.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      echo xoo_wl_emails()->emails[ $_GET['type'] ]->preview_email_template( $rows[0]-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
