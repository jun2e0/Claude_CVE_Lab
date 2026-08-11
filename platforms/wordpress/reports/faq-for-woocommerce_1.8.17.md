# Vulnerability Scan Report — `faq-for-woocommerce` v1.8.17

- Generated: 2026-08-11 22:38:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31e997df90439f4a838a84aaf978546b8df7e386a2ecaf4cd0f657cd9d4109fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 10 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 10 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin/class-ffw-metaboxes.php:704` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ffw-metaboxes.php
+++ b/includes/admin/class-ffw-metaboxes.php
@@ -704 +704 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( "ffw_{$removed_page_type}_faqs", $faq_ids );
```

### 🟢 OPTIONS_WRITE — `includes/admin/class-ffw-metaboxes.php:734` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ffw-metaboxes.php
+++ b/includes/admin/class-ffw-metaboxes.php
@@ -734 +734 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( "ffw_{$page_type}_faqs", $faq_ids );
```

### 🟢 OPTIONS_WRITE — `includes/admin/faq-woocommerce-admin-functions.php:569` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/faq-woocommerce-admin-functions.php
+++ b/includes/admin/faq-woocommerce-admin-functions.php
@@ -569 +569 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option('ffw_general_settings', $ffw_options);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-faq-woocommerce-admin-notices.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_save_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ffw_save_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-faq-woocommerce-admin-notices.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_hide_coupon_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ffw_hide_coupon_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-faq-woocommerce-ai-faqs.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_insert_ai_faqs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax insert_ai_faqs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_insert_new_faq`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ffw_insert_new_faq() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:199` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_hide_discount_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_hide_discount_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:241` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_delete_all_faqs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_delete_all_faqs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:305` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_delete_single_faq`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_delete_single_faq() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:373` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_sort_faq_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_sort_faq_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:443` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_insert_data_from_search`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_insert_data_from_search() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/faq-woocommerce-admin-functions.php:533` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ffw_activate_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ffw_activate_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-ffw-suggest-plugins.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ffw-plugin-info-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-ffw-metaboxes.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ffw-metaboxes.php
+++ b/includes/admin/class-ffw-metaboxes.php
@@ -179 +179 @@
+                        // FIX: esc_html( $product_ids )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="ffw_faq_save_products" value="<?php echo esc_html(implode(',', $product_ids)); ?>">
```

### ⚫ XSS — `includes/admin/class-ffw-metaboxes.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ffw-metaboxes.php
+++ b/includes/admin/class-ffw-metaboxes.php
@@ -230 +230 @@
+                        // FIX: esc_html( $cat_ids )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="ffw_faq_save_categories" value="<?php echo esc_html(implode(',', $cat_ids)); ?>">
```

### ⚫ XSS — `includes/admin/class-ffw-metaboxes.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ffw-metaboxes.php
+++ b/includes/admin/class-ffw-metaboxes.php
@@ -279 +279 @@
+                        // FIX: esc_html( $tag_ids )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="ffw_faq_save_tags" value="<?php echo esc_html(implode(',', $tag_ids)); ?>">
```

### ⚫ XSS — `includes/admin/faq-woocommerce-admin-functions.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/faq-woocommerce-admin-functions.php
+++ b/includes/admin/faq-woocommerce-admin-functions.php
@@ -82 +82 @@
+                            // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="ffw_product_page_id" value="<?php echo isset($_GET['post']) ? esc_html($_GET['post']) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          faq-for-woocommerce
Version:         1.8.17
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      14  FalsePositives(x-verified): 4
Root Cause:      update_option( "ffw_{$removed_page_type}_faqs", $faq_ids );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
