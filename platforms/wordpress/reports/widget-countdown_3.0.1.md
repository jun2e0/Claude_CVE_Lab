# Vulnerability Scan Report — `widget-countdown` v3.0.1

- Generated: 2026-07-31 15:53:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1884639cec6db7aa8ea86690f58f8bb4ed323726c13e235da88617e10e0c8fa9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/Integration/WooCommerce.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Integration/WooCommerce.php
+++ b/includes/Integration/WooCommerce.php
@@ -35 +35 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->create_timer_select($timer); ?>
```

### 🟢 XSS — `includes/frontend/Frontend.php:340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/frontend/Frontend.php
+++ b/includes/frontend/Frontend.php
@@ -340 +340 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->controller($timer, $theme);
```

### 🔵 OPTIONS_WRITE — `includes/admin/PopupController.php:582` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/PopupController.php
+++ b/includes/admin/PopupController.php
@@ -582 +582 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wpdevart_countdown_popup_enable', sanitize_text_field( $_POST['countdown_page_mode'] ) );
```

### 🔵 OPTIONS_WRITE — `includes/admin/StickyBarController.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/StickyBarController.php
+++ b/includes/admin/StickyBarController.php
@@ -217 +217 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option(self::$enable_key,sanitize_text_field($_POST['sticky_bar_page_mode']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/frontend/Frontend.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpda_woo_expire_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_expire_product() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpda_woo_expire_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          widget-countdown
Version:         3.0.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <?php echo $this->create_timer_select($timer); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
