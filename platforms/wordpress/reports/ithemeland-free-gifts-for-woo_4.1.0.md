# Vulnerability Scan Report — `ithemeland-free-gifts-for-woo` v4.1.0

- Generated: 2026-07-26 11:47:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0fb224a07f82afc8d358beedaa396d6f760e14f29b2b15dd97e19f3eeaf0395`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### ⚪ XSS — `views/layout/tabs_title.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout/tabs_title.php
+++ b/views/layout/tabs_title.php
@@ -7 +7 @@
-    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'rules') ? 'selected' : ''; //phpcs:ignore 
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
+    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'rules') ? 'selected' : ''; //phpcs:ignore
```

### ⚪ XSS — `views/layout/tabs_title.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout/tabs_title.php
+++ b/views/layout/tabs_title.php
@@ -13 +13 @@
-    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'settings') ? 'selected' : ''; //phpcs:ignore 
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
+    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'settings') ? 'selected' : ''; //phpcs:ignore
```

### ⚪ XSS — `views/layout/tabs_title.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout/tabs_title.php
+++ b/views/layout/tabs_title.php
@@ -19 +19 @@
-    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'shortcodes') ? 'selected' : ''; //phpcs:ignore 
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
+    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'shortcodes') ? 'selected' : ''; //phpcs:ignore
```

### ⚪ XSS — `views/layout/tabs_title.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout/tabs_title.php
+++ b/views/layout/tabs_title.php
@@ -25 +25 @@
-    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'reports') ? 'selected' : ''; //phpcs:ignore 
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
+    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'reports') ? 'selected' : ''; //phpcs:ignore
```

### ⚪ XSS — `views/layout/tabs_title.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/layout/tabs_title.php
+++ b/views/layout/tabs_title.php
@@ -31 +31 @@
-    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'offer_rules') ? 'selected' : ''; //phpcs:ignore 
+    // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
+    <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'offer_rules') ? 'selected' : ''; //phpcs:ignore
```

### ⚪ XSS — `views/reports/tabs_title.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -11 +11 @@
+            // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="javascript:;" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'customers') ? 'selected' : ''; //phpcs:ignore ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/classes/front-order.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajax_add_free_gifts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler itg_ajax_add_free_gifts() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jkhKJSdd4576d234Z'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/reports/tabs_title.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -7 +7 @@
+        // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'dashboard'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo ((empty($_GET['sub-page'])) || ($_GET['sub-page'] == 'dashboard')) ? 'selected' : ''; //phpcs:ignore ?>"><?php esc_html_e('Dashboard', 'ithemeland-free-gifts-for-woo'); ?></a></li>
```

### ⚫ XSS — `views/reports/tabs_title.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -8 +8 @@
+        // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'rules'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'rules') ? 'selected' : ''; //phpcs:ignore ?>"><?php esc_html_e('Rules', 'ithemeland-free-gifts-for-woo'); ?></a></li>
```

### ⚫ XSS — `views/reports/tabs_title.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -9 +9 @@
+        // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'orders'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'orders') ? 'selected' : ''; //phpcs:ignore ?>"><?php esc_html_e('Orders', 'ithemeland-free-gifts-for-woo'); ?></a></li>
```

### ⚫ XSS — `views/reports/tabs_title.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -16 +16 @@
+                // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'customers', 'sub-menu' => 'all-customers'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'customers' && !empty($_GET['sub-menu']) && $_GET['sub-menu'] == 'all-customers') ? 'selected-sub-menu' : '';  //phpcs:ignore ?>"><?php esc_html_e('All customers', 'ithemeland-free-gifts-for-woo'); ?></a>
```

### ⚫ XSS — `views/reports/tabs_title.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -17 +17 @@
+                // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'customers', 'sub-menu' => 'used-rules-by-customer'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'customers' && !empty($_GET['sub-menu']) && $_GET['sub-menu'] == 'used-rules-by-customer') ? 'selected-sub-menu' : '';  //phpcs:ignore ?>"><?php esc_html_e('Used rules by customer', 'ithemeland-free-gifts-for-woo'); ?></a>
```

### ⚫ XSS — `views/reports/tabs_title.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -21 +21 @@
+            // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(add_query_arg(["sub-page" => 'products'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'products') ? 'selected' : ''; //phpcs:ignore ?>">
```

### ⚫ XSS — `views/reports/tabs_title.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -26 +26 @@
+                // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'products', 'sub-menu' => 'products'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'products' && !empty($_GET['sub-menu']) && $_GET['sub-menu'] == 'products') ? 'selected-sub-menu' : '';  //phpcs:ignore ?>"><?php esc_html_e('Products', 'ithemeland-free-gifts-for-woo'); ?></a>
```

### ⚫ XSS — `views/reports/tabs_title.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports/tabs_title.php
+++ b/views/reports/tabs_title.php
@@ -27 +27 @@
+                // FIX: esc_html( $_GET['sub-page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><a href="<?php echo esc_url(add_query_arg(["sub-page" => 'products', 'sub-menu' => 'gotten-gifts-by-customer'], WGBL_REPORTS_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-page']) && $_GET['sub-page'] == 'products' && !empty($_GET['sub-menu']) && $_GET['sub-menu'] == 'gotten-gifts-by-customer') ? 'selected-sub-menu' : '';  //phpcs:ignore ?>"><?php esc_html_e('Received gifts by customer', 'ithemeland-free-gifts-for-woo'); ?></a>
```

### ⚫ XSS — `views/settings/tabs.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings/tabs.php
+++ b/views/settings/tabs.php
@@ -9 +9 @@
-                <li><a href="<?php echo esc_url(add_query_arg(["tab" => "settings", "sub-tab" => esc_attr($itfreegift_name)], WGBL_MAIN_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-tab']) && $_GET['sub-tab'] == esc_attr($itfreegift_name)) ? 'active' : '';  //phpcs:ignore 
+                // FIX: esc_html( $itfreegift_name )   /* or esc_attr / wp_kses_post depending on context */
+                <li><a href="<?php echo esc_url(add_query_arg(["tab" => "settings", "sub-tab" => esc_attr($itfreegift_name)], WGBL_MAIN_PAGE)); ?>" class="<?php echo (!empty($_GET['sub-tab']) && $_GET['sub-tab'] == esc_attr($itfreegift_name)) ? 'active' : '';  //phpcs:ignore
```

---

```
======================================
Round Summary

Target:          ithemeland-free-gifts-for-woo
Version:         4.1.0
Finding:         xss via echo
Status:          needs_review
Candidates:      7  FalsePositives(x-verified): 9
Root Cause:      <a class="<?php echo (isset($_GET['tab']) && $_GET['tab'] == 'rules') ? 'selecte
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
