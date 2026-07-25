# Vulnerability Scan Report — `webappick-pdf-invoice-for-woocommerce` v3.7.85

- Generated: 2026-07-25 02:02:59Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `88cfb2aa6cc3e8008c90350d640ffa8cea4eac64f6ed83073456b684f7800ac0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/hooks.php:330` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -330 +330 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo '<tr><td class="order-data-label">'.$value.'</td><td class="order-data-value">'.': '.$order_meta.'</td></tr>';//phpcs:ignore
```

### 🔵 LFI — `includes/class-woo-invoice-hooks.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-invoice-hooks.php
+++ b/includes/class-woo-invoice-hooks.php
@@ -176 +176 @@
+		// FIX: use an allowlist; validate_file($get_font_content) and restrict to a known base dir
 		$get_font_content = file_get_contents( $_FILES['file']['tmp_name'] ); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-invoice-hooks.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpifw_save_pdf_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_pdf_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notices/admin-notice-for-review.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woo_invoice_save_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woo_invoice_save_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notices/admin-notice-for-review.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woo_invoice_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woo_invoice_hide_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `includes/class-woo-invoice-hooks.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-invoice-hooks.php
+++ b/includes/class-woo-invoice-hooks.php
@@ -213 +213 @@
+				    // FIX: sanitize_file_name( basename( $safe_file_name ) ) + base-dir containment check
 				    file_put_contents( CHALLAN_FREE_FONT_DIR . $safe_file_name, $get_font_content ); //phpcs:ignore
```

### ⚫ PATH_TRAVERSAL — `includes/class-woo-invoice-hooks.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-invoice-hooks.php
+++ b/includes/class-woo-invoice-hooks.php
@@ -232 +232 @@
+			    // FIX: sanitize_file_name( basename( $zip_path ) ) + base-dir containment check
 			    file_put_contents( $zip_path, $get_font_content ); //phpcs:ignore
```

### ⚫ XSS — `admin/partials/tabs/bulk-download-tab.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabs/bulk-download-tab.php
+++ b/admin/partials/tabs/bulk-download-tab.php
@@ -228 +228 @@
-                        <p style="margin:0; color:red; margin-top: -15px"> <?php echo esc_html(sanitize_text_field(wp_unslash($_GET['message']))); //phpcs:ignore 
+                        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
+                        <p style="margin:0; color:red; margin-top: -15px"> <?php echo esc_html(sanitize_text_field(wp_unslash($_GET['message']))); //phpcs:ignore
```

---

```
======================================
Round Summary

Target:          webappick-pdf-invoice-for-woocommerce
Version:         3.7.85
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      echo '<tr><td class="order-data-label">'.$value.'</td><td class="order-data-valu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
