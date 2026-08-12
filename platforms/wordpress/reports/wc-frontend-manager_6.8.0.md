# Vulnerability Scan Report — `wc-frontend-manager` v6.8.0

- Generated: 2026-08-12 05:45:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac72942a8d14861a9a8f38f7b54e9126ce6f2abc202ca5390ecba950f6f76e37`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 31 |
| 🔶 axis_review | 60 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 24 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 16 |

> Knowledge base has 17 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `controllers/enquiry/wcfm-controller-enquiry-manage.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/enquiry/wcfm-controller-enquiry-manage.php
+++ b/controllers/enquiry/wcfm-controller-enquiry-manage.php
@@ -43 +43 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟡 XSS — `controllers/articles/wcfm-controller-articles-manage.php:209` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/articles/wcfm-controller-articles-manage.php
+++ b/controllers/articles/wcfm-controller-articles-manage.php
@@ -209 +209 @@
+// FIX: esc_html( $wcfm_articles_manage_messages['article_published'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": true, "message": "' . esc_html( apply_filters( 'article_published_message', $wcfm_articles_manage_messages['article_published'], $new_article_id ) ) . '", "redirect": "' . esc_url( apply_filters( 'wcfm_article_save_publish_redirect', get_permalink( $new_article_id ), $new_article_id ) ) . '", "id": "' . $new_article_id . '", "title": "' . esc_html( get_the_title( $new_article_id ) ) . '"}';
```

### 🟡 XSS — `controllers/articles/wcfm-controller-articles-manage.php:216` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/articles/wcfm-controller-articles-manage.php
+++ b/controllers/articles/wcfm-controller-articles-manage.php
@@ -216 +216 @@
+// FIX: esc_html( $wcfm_articles_manage_messages['article_pending'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": true, "message": "' . esc_html( apply_filters( 'article_pending_message', $wcfm_articles_manage_messages['article_pending'], $new_article_id ) ) . '", "redirect": "' . esc_url( apply_filters( 'wcfm_article_save_pending_redirect', get_wcfm_articles_manage_url( $new_article_id ), $new_article_id ) ) . '", "id": "' . $new_article_id . '", "title": "' . esc_html( get_the_title( $new_article_id ) ) . '"}';
```

### 🟡 XSS — `controllers/articles/wcfm-controller-articles.php:188` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/articles/wcfm-controller-articles.php
+++ b/controllers/articles/wcfm-controller-articles.php
@@ -188 +188 @@
+// FIX: esc_html( $wcfm_articles_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_articles_json;
```

### 🟡 XSS — `controllers/coupons/wcfm-controller-coupons.php:137` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/coupons/wcfm-controller-coupons.php
+++ b/controllers/coupons/wcfm-controller-coupons.php
@@ -137 +137 @@
+// FIX: esc_html( $wcfm_coupons_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_coupons_json;
```

### 🟡 XSS — `controllers/customers/wcfm-controller-customers-details.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/customers/wcfm-controller-customers-details.php
+++ b/controllers/customers/wcfm-controller-customers-details.php
@@ -432 +432 @@
+// FIX: esc_html( $wcfm_bookings_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_bookings_json;
```

### 🟡 XSS — `controllers/customers/wcfm-controller-customers-details.php:615` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/customers/wcfm-controller-customers-details.php
+++ b/controllers/customers/wcfm-controller-customers-details.php
@@ -615 +615 @@
+// FIX: esc_html( $wcfm_appointments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_appointments_json;
```

### 🟡 XSS — `controllers/customers/wcfm-controller-customers.php:257` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/customers/wcfm-controller-customers.php
+++ b/controllers/customers/wcfm-controller-customers.php
@@ -257 +257 @@
+// FIX: esc_html( $wcfm_customers_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_customers_json;
```

### 🟡 XSS — `controllers/knowledgebase/wcfm-controller-knowledgebase.php:146` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/knowledgebase/wcfm-controller-knowledgebase.php
+++ b/controllers/knowledgebase/wcfm-controller-knowledgebase.php
@@ -146 +146 @@
+// FIX: esc_html( $wcfm_knowledgebases_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_knowledgebases_json;
```

### 🟡 XSS — `controllers/listings/wcfm-controller-applications.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/listings/wcfm-controller-applications.php
+++ b/controllers/listings/wcfm-controller-applications.php
@@ -263 +263 @@
+// FIX: esc_html( $wcfm_applications_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_applications_json;
```

### 🟡 XSS — `controllers/listings/wcfm-controller-listings.php:322` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/listings/wcfm-controller-listings.php
+++ b/controllers/listings/wcfm-controller-listings.php
@@ -322 +322 @@
+// FIX: esc_html( $wcfm_listings_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_listings_json;
```

### 🟡 XSS — `controllers/messages/wcfm-controller-messages.php:287` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/messages/wcfm-controller-messages.php
+++ b/controllers/messages/wcfm-controller-messages.php
@@ -287 +287 @@
+// FIX: esc_html( $wcfm_messages_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_messages_json;
```

### 🟡 XSS — `controllers/notice/wcfm-controller-notices.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/notice/wcfm-controller-notices.php
+++ b/controllers/notice/wcfm-controller-notices.php
@@ -122 +122 @@
+// FIX: esc_html( $wcfm_notices_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_notices_json;
```

### 🟡 XSS — `controllers/orders/wcfm-controller-dokan-orders.php:321` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-dokan-orders.php
+++ b/controllers/orders/wcfm-controller-dokan-orders.php
@@ -321 +321 @@
+// FIX: esc_html( $wcfm_orders_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_orders_json;
```

### 🟡 XSS — `controllers/products-manager/wcfm-controller-products-manage.php:58` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/products-manager/wcfm-controller-products-manage.php
+++ b/controllers/products-manager/wcfm-controller-products-manage.php
@@ -58 +58 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟡 XSS — `controllers/products-manager/wcfm-controller-products-manage.php:142` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/products-manager/wcfm-controller-products-manage.php
+++ b/controllers/products-manager/wcfm-controller-products-manage.php
@@ -142 +142 @@
+// FIX: esc_html( $wcfm_products_manage_messages['sku_unique'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . esc_html( $wcfm_products_manage_messages['sku_unique'] ) . '", "id": "' . $new_product_id . '", "redirect": "' . esc_url( get_permalink( $new_product_id ) ) . '"}';
```

### 🟡 XSS — `controllers/products-manager/wcfm-controller-products-manage.php:327` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/products-manager/wcfm-controller-products-manage.php
+++ b/controllers/products-manager/wcfm-controller-products-manage.php
@@ -327 +327 @@
+// FIX: esc_html( $errors )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . esc_html( $errors->get_error_message() ) . '", "id": "' . $new_product_id . '", "redirect": "' . esc_url( get_permalink( $new_product_id ) ) . '"}';
```

### 🟡 XSS — `controllers/products-manager/wcfm-controller-products-manage.php:640` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/products-manager/wcfm-controller-products-manage.php
+++ b/controllers/products-manager/wcfm-controller-products-manage.php
@@ -640 +640 @@
+// FIX: esc_html( $errors )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . esc_html( $errors->get_error_message() ) . '", "id": "' . $new_product_id . '", "redirect": "' . esc_url( get_permalink( $new_product_id ) ) . '"}';
```

### 🟡 XSS — `controllers/reports/wcfm-controller-reports-out-of-stock.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/reports/wcfm-controller-reports-out-of-stock.php
+++ b/controllers/reports/wcfm-controller-reports-out-of-stock.php
@@ -132 +132 @@
+// FIX: esc_html( $wcfm_out_of_stocks_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_out_of_stocks_json;
```

### 🟡 XSS — `controllers/vendors/wcfm-controller-vendors.php:278` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/vendors/wcfm-controller-vendors.php
+++ b/controllers/vendors/wcfm-controller-vendors.php
@@ -278 +278 @@
+// FIX: esc_html( $wcfm_vendors_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_vendors_json;
```

### 🟡 XSS — `controllers/wc_bookings/wcfm-controller-wcbookings.php:248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/wc_bookings/wcfm-controller-wcbookings.php
+++ b/controllers/wc_bookings/wcfm-controller-wcbookings.php
@@ -248 +248 @@
+// FIX: esc_html( $wcfm_bookings_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_bookings_json;
```

### 🟡 XSS — `controllers/withdrawal/dokan/wcfm-controller-payments.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/dokan/wcfm-controller-payments.php
+++ b/controllers/withdrawal/dokan/wcfm-controller-payments.php
@@ -122 +122 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php:131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
@@ -131 +131 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/wcfm/wcfm-controller-payments.php:236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-payments.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-payments.php
@@ -236 +236 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php:231` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
@@ -231 +231 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php:188` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
@@ -188 +188 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal.php
@@ -174 +174 @@
+// FIX: esc_html( $wcfm_withdrawals_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_withdrawals_json;
```

### 🟡 XSS — `controllers/withdrawal/wcmp/wcfm-controller-payments.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcmp/wcfm-controller-payments.php
+++ b/controllers/withdrawal/wcmp/wcfm-controller-payments.php
@@ -101 +101 @@
+// FIX: esc_html( $wcfm_payments_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_payments_json;
```

### 🟡 XSS — `controllers/withdrawal/wcmp/wcfm-controller-withdrawal.php:113` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcmp/wcfm-controller-withdrawal.php
+++ b/controllers/withdrawal/wcmp/wcfm-controller-withdrawal.php
@@ -113 +113 @@
+// FIX: esc_html( $wcfm_withdrawals_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_withdrawals_json;
```

### 🟡 SSRF — `views/settings/wcfm-view-wcfmmarketplace-settings.php:1195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/settings/wcfm-view-wcfmmarketplace-settings.php
+++ b/views/settings/wcfm-view-wcfmmarketplace-settings.php
@@ -1195 +1195 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post(
```

### 🟡 SSRF — `views/settings/wcfm-view-wcmarketplace-settings.php:560` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/settings/wcfm-view-wcmarketplace-settings.php
+++ b/views/settings/wcfm-view-wcmarketplace-settings.php
@@ -560 +560 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post(
```

### 🟡 SSRF — `views/settings/wcfm-view-wcpvendors-settings.php:320` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/settings/wcfm-view-wcpvendors-settings.php
+++ b/views/settings/wcfm-view-wcpvendors-settings.php
@@ -320 +320 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post(
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-dokan-orders.php:94` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-dokan-orders.php
+++ b/controllers/orders/wcfm-controller-dokan-orders.php
@@ -94 +94 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-dokan-orders.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-dokan-orders.php
+++ b/controllers/orders/wcfm-controller-dokan-orders.php
@@ -145 +145 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_orders_array )   /* never interpolate raw */
 $wcfm_orders_array = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php:124` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php
+++ b/controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php
@@ -124 +124 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php:186` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php
+++ b/controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php
@@ -186 +186 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcmarketplace-orders.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcmarketplace-orders.php
+++ b/controllers/orders/wcfm-controller-wcmarketplace-orders.php
@@ -91 +91 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcmarketplace-orders.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcmarketplace-orders.php
+++ b/controllers/orders/wcfm-controller-wcmarketplace-orders.php
@@ -142 +142 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcpvendors-orders.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcpvendors-orders.php
+++ b/controllers/orders/wcfm-controller-wcpvendors-orders.php
@@ -80 +80 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcpvendors-orders.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcpvendors-orders.php
+++ b/controllers/orders/wcfm-controller-wcpvendors-orders.php
@@ -127 +127 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcvendors-orders.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcvendors-orders.php
+++ b/controllers/orders/wcfm-controller-wcvendors-orders.php
@@ -90 +90 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
 $total_items = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/orders/wcfm-controller-wcvendors-orders.php:137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/orders/wcfm-controller-wcvendors-orders.php
+++ b/controllers/orders/wcfm-controller-wcvendors-orders.php
@@ -137 +137 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->get_results( $sql );
```

### 🟢 XSS — `controllers/settings/wcfm-controller-wcfmmarketplace-settings.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/settings/wcfm-controller-wcfmmarketplace-settings.php
+++ b/controllers/settings/wcfm-controller-wcfmmarketplace-settings.php
@@ -54 +54 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟢 XSS — `controllers/settings/wcfm-controller-wcmarketplace-settings.php:36` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/settings/wcfm-controller-wcmarketplace-settings.php
+++ b/controllers/settings/wcfm-controller-wcmarketplace-settings.php
@@ -36 +36 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟢 OPTIONS_WRITE — `controllers/settings/wcfm-controller-wcmarketplace-settings.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/controllers/settings/wcfm-controller-wcmarketplace-settings.php
+++ b/controllers/settings/wcfm-controller-wcmarketplace-settings.php
@@ -210 +210 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_name, $shipping_details );
```

### 🟢 XSS — `controllers/settings/wcfm-controller-wcvendors-settings.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/settings/wcfm-controller-wcvendors-settings.php
+++ b/controllers/settings/wcfm-controller-wcvendors-settings.php
@@ -34 +34 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟢 XSS — `controllers/vendors/wcfm-controller-vendors-new.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/vendors/wcfm-controller-vendors-new.php
+++ b/controllers/vendors/wcfm-controller-vendors-new.php
@@ -51 +51 @@
+// FIX: esc_html( $custom_validation_error )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": false, "message": "' . $custom_validation_error . '"}';
```

### 🟢 SQLI — `controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
@@ -48 +48 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $filtered_withdrawal_requests_count )   /* never interpolate raw */
 $filtered_withdrawal_requests_count = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php:74` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php
@@ -74 +74 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_withdrawal_requests_array )   /* never interpolate raw */
 $wcfm_withdrawal_requests_array = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-payments.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-payments.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-payments.php
@@ -70 +70 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $filtered_payment_count )   /* never interpolate raw */
 $filtered_payment_count = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-payments.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-payments.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-payments.php
@@ -99 +99 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_payments_array )   /* never interpolate raw */
 $wcfm_payments_array = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
@@ -78 +78 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $filtered_withdrawal_requests_count )   /* never interpolate raw */
 $filtered_withdrawal_requests_count = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php
@@ -113 +113 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_withdrawal_requests_array )   /* never interpolate raw */
 $wcfm_withdrawal_requests_array = $wpdb->get_results( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
@@ -79 +79 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $filtered_withdrawal_requests_count )   /* never interpolate raw */
 $filtered_withdrawal_requests_count = $wpdb->get_var( $sql );
```

### 🟢 SQLI — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php:110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
+++ b/controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php
@@ -110 +110 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_reverse_withdrawal_requests_array )   /* never interpolate raw */
 $wcfm_reverse_withdrawal_requests_array = $wpdb->get_results( $sql );
```

### 🟢 OPTIONS_WRITE — `helpers/wcfm-core-functions.php:2222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_val)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/helpers/wcfm-core-functions.php
+++ b/helpers/wcfm-core-functions.php
@@ -2222 +2222 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $key . '_' . $current_language, $option_val );
```

### 🔵 XSS — `core/class-wcfm-ajax.php:562` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -562 +562 @@
+					// FIX: esc_html( $nbsp )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<label class="selectit">' . $nbsp . '<input type="checkbox" class="wcfm-checkbox" name="product_custom_taxonomies[' . $taxonomy . '][]" value="' . esc_attr( $term->term_id ) . '" checked />' . esc_html( $term->name ) . '</label>';
```

### 🔵 OPTIONS_WRITE — `helpers/class-wcfm-setup-bak.php:2022` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/helpers/class-wcfm-setup-bak.php
+++ b/helpers/class-wcfm-setup-bak.php
@@ -2022 +2022 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wcfm_withdrawal_options', wc_clean( $_POST['wcfm_withdrawal_options'] ) );
```

### 🔵 OPTIONS_WRITE — `helpers/class-wcfm-setup.php:2398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/helpers/class-wcfm-setup.php
+++ b/helpers/class-wcfm-setup.php
@@ -2398 +2398 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wcfm_withdrawal_options', wc_clean( $_POST['wcfm_withdrawal_options'] ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-wcfm-ajax.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcfm_menu_toggler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcfm_menu_toggler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/messages/wcfm-controller-messages.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_messages reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/enquiry/wcfm-controller-enquiry.php:82` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_enquiries reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/enquiry/wcfm-controller-enquiry.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_enquirys_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/messages/wcfm-controller-messages.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_mesaages reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-dokan-orders.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-dokan-orders.php:145` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_orders_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-orders.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $vendor_orders_list reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcfmmarketplace-itemized-orders.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcfmmarketplace-orders.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_item_results reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcfmmarketplace-orders.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcmarketplace-orders.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcmarketplace-orders.php:142` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcpvendors-orders.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcpvendors-orders.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcvendors-orders.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/orders/wcfm-controller-wcvendors-orders.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $filtered_withdrawal_requests_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/dokan/wcfm-controller-withdrawal-requests.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_withdrawal_requests_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-payments.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $filtered_payment_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-payments.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_payments_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $filtered_withdrawal_requests_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-requests.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_withdrawal_requests_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $filtered_withdrawal_requests_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/withdrawal/wcfm/wcfm-controller-withdrawal-reverse.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_reverse_withdrawal_requests_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/reports/class-wcfm-report-analytics.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/reports/class-wcfm-report-analytics.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `core/class-wcfm-notification.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_mesaages reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `views/dashboard/wcfm-view-dashboard.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $lowinstock_count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `views/dashboard/wcfm-view-dashboard.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $outofstock_count reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/articles/wcfm-view-articles-manage.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_wcfm_article_views)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dashboard/wcfm-view-dashboard.php:320` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/dashboard/wcfm-view-dashboard.php:326` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/integrations/wcfm-view-epeken-products-manage.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=epeken_data_asal_kota)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/listings/wcfm-view-listings.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=job_manager_submit_job_form_page_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/orders/wcfm-view-orders-details.php:282` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=time_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/orders/wcfm-view-orders-details.php:840` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/products-manager/wcfm-view-products-manage.php:506` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_wcfm_product_views)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/settings/wcfm-view-wcmarketplace-settings.php:362` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=timezone_string)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/withdrawal/wcmp/wcfm-view-transaction-details.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=admin_email)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/products-manager/wcfm-controller-customfield-products-manage.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/products-manager/wcfm-controller-integrations-products-manage.php:138` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/products-manager/wcfm-controller-integrations-products-manage.php:779` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sku, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/products-manager/wcfm-controller-integrations-products-manage.php:786` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sku, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/products-manager/wcfm-controller-integrations-products-manage.php:801` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=product_origin, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-ajax.php:1284` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_wcfm_menu_toggle_state, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-policy.php:326` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_dps_ship_policy, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-policy.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_dps_refund_policy, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-wcsubscriptions.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-wcsubscriptions.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-wcsubscriptions.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_subscription_length, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-xasubscriptions.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-xasubscriptions.php:195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfm-xasubscriptions.php:199` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_subscription_length, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfm-setup-bak.php:2022` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wcfm_withdrawal_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfm-setup.php:2398` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=wcfm_withdrawal_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfm-stripe-connect-client.php:299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfm-stripe-connect-client.php:355` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/class-wcfm-ajax.php:1277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wcfm_menu_toggler is [PUBLIC | HIGH] with guard=wcfm_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/class-wcfm-ajax.php:1948` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wcfm_store_external_product_view_update is [PUBLIC | HIGH] with guard=wcfm_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `controllers/enquiry/wcfm-controller-enquiry.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/enquiry/wcfm-controller-enquiry.php
+++ b/controllers/enquiry/wcfm-controller-enquiry.php
@@ -119 +119 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_enquirys_array )   /* never interpolate raw */
 $wcfm_enquirys_array = $wpdb->get_results( $enquiry_query );
```

### ⚫ SQLI — `controllers/messages/wcfm-controller-messages.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/controllers/messages/wcfm-controller-messages.php
+++ b/controllers/messages/wcfm-controller-messages.php
@@ -92 +92 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_mesaages )   /* never interpolate raw */
 $total_mesaages = $wpdb->get_var( $sql );
```

### ⚫ SQLI — `controllers/messages/wcfm-controller-messages.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/controllers/messages/wcfm-controller-messages.php
+++ b/controllers/messages/wcfm-controller-messages.php
@@ -134 +134 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wcfm_messages )   /* never interpolate raw */
 $wcfm_messages = $wpdb->get_results( $sql );
```

### ⚫ XSS — `controllers/notice/wcfm-controller-notice-reply.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/notice/wcfm-controller-notice-reply.php
+++ b/controllers/notice/wcfm-controller-notice-reply.php
@@ -45 +45 @@
+				// FIX: esc_html( $wcfm_notice_messages['reply_published'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '{"status": true, "message": "' . esc_html( $wcfm_notice_messages['reply_published'] ) . '", "redirect": "' . esc_url( get_wcfm_notice_view_url( absint( $_POST['topic_id'] ) ) . '#topic_reply_' . $new_notice_id ) . '"}';
```

### ⚫ XSS — `core/class-wcfm-ajax.php:559` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -559 +559 @@
+				// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<li class="product_cats_checklist_item checklist_item_' . esc_attr( $term->term_id ) . '" data-item="' . esc_attr( $term->term_id ) . '">';
```

### ⚫ XSS — `core/class-wcfm-ajax.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-ajax.php
+++ b/core/class-wcfm-ajax.php
@@ -564 +564 @@
+					// FIX: esc_html( $nbsp )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<label class="selectit">' . $nbsp . '<input type="checkbox" class="wcfm-checkbox" name="product_cats[]" value="' . esc_attr( $term->term_id ) . '" checked /><span>' . esc_html( $term->name ) . '</span></label>';
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -547 +547 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
 				$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries WHERE ID IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -548 +548 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries_meta WHERE enquiry_id IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ SQLI — `core/class-wcfm-enquiry.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfm-enquiry.php
+++ b/core/class-wcfm-enquiry.php
@@ -549 +549 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}wcfm_enquiries_response WHERE enquiry_id IN ({$enquiry_ids_placeholder})", $enquiry_ids ) );
```

### ⚫ XSS — `views/reports/wcfm-view-reports-dokan-sales-by-date.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-dokan-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-dokan-sales-by-date.php
@@ -66 +66 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e( 'Sales BY Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-sales-by-date.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-sales-by-date.php
@@ -66 +66 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e( 'Sales BY Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
@@ -94 +94 @@
+					// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo __( 'Sales by', 'wc-frontend-manager' ) . ' ' . apply_filters( 'wcfm_sold_by_label', '', __( 'Store', 'wc-frontend-manager' ) ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcfmmarketplace-sales-by-date.php
@@ -100 +100 @@
+					// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 					<?php _e( 'Sales by Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcmarketplace-sales-by-date.php
@@ -64 +64 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e( 'Sales BY Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcpvendors-sales-by-date.php
@@ -65 +65 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e( 'Sales BY Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

### ⚫ XSS — `views/reports/wcfm-view-reports-wcvendors-sales-by-date.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/wcfm-view-reports-wcvendors-sales-by-date.php
+++ b/views/reports/wcfm-view-reports-wcvendors-sales-by-date.php
@@ -64 +64 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				<?php _e( 'Sales BY Date', 'wc-frontend-manager' ); ?> - <?php echo esc_html( sprintf( _x( 'From %1$s to %2$s', 'start date and end date', 'wc-frontend-manager' ), wc_clean( $_GET['start_date'] ), wc_clean( $_GET['end_date'] ) ) ); ?><span></span>
```

---

```
======================================
Round Summary

Target:          wc-frontend-manager
Version:         6.8.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      120  FalsePositives(x-verified): 16
Root Cause:      echo '{"status": false, "message": "' . $custom_validation_error . '"}';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
