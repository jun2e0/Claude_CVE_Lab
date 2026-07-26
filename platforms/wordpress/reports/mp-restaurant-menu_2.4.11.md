# Vulnerability Scan Report — `mp-restaurant-menu` v2.4.11

- Generated: 2026-07-26 13:18:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b8ef77ada90e224769133cb027a9ca60181dd82523efb1dcbb8a6315c766e7bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/models/shop/gateways/paypal.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/gateways/paypal.php
+++ b/classes/models/shop/gateways/paypal.php
@@ -212 +212 @@
+// FIX: json_decode($menu_items) OR unserialize($menu_items, ['allowed_classes' => false])
 $menu_items = maybe_unserialize($payment_data['menu_items']);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `classes/models/shop/class-purchase.php:794` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/class-purchase.php
+++ b/classes/models/shop/class-purchase.php
@@ -794 +794 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 				wp_redirect($_SERVER['HTTP_REFERER']); // phpcs:ignore
```

### ⚫ OPEN_REDIRECT — `classes/models/shop/class-purchase.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/class-purchase.php
+++ b/classes/models/shop/class-purchase.php
@@ -802 +802 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 			wp_redirect($this->get('checkout')->get_checkout_uri($_SERVER['QUERY_STRING'])); // phpcs:ignore
```

### ⚫ LFI — `classes/models/shop/gateways/paypal-standard.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/gateways/paypal-standard.php
+++ b/classes/models/shop/gateways/paypal-standard.php
@@ -219 +219 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = file_get_contents('php://input');
```

### ⚫ XSS — `classes/models/shop/reports/customer-report-class.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/reports/customer-report-class.php
+++ b/classes/models/shop/reports/customer-report-class.php
@@ -85 +85 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `classes/models/shop/reports/customer-report-class.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/models/shop/reports/customer-report-class.php
+++ b/classes/models/shop/reports/customer-report-class.php
@@ -87 +87 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          mp-restaurant-menu
Version:         2.4.11
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      $menu_items = maybe_unserialize($payment_data['menu_items']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
