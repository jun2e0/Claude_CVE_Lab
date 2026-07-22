# Vulnerability Scan Report — `enhanced-e-commerce-for-woocommerce-store` v7.2.22

- Generated: 2026-07-22 08:17:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d162935eb1d25d2cce483b95a84b39bc97cecaacdad78f51bdba57a567bcc1c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 7 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/partials/single-pixel-settings.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/single-pixel-settings.php
+++ b/admin/partials/single-pixel-settings.php
@@ -212 +212 @@
+// FIX: use an allowlist; validate_file($subpage) and restrict to a known base dir
 require_once("singlepixelsettings/" . $subpage . '.php');
```

### 🟡 LFI — `includes/setup/class-conversios-analytics-reports.php:343` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/setup/class-conversios-analytics-reports.php
+++ b/includes/setup/class-conversios-analytics-reports.php
@@ -343 +343 @@
+// FIX: use an allowlist; validate_file($subpage) and restrict to a known base dir
 require_once(ENHANCAD_PLUGIN_DIR . "admin/partials/reports/" . $subpage . '.php');
```

### ⚪ XSS — `admin/partials/single-pixel-settings.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/single-pixel-settings.php
+++ b/admin/partials/single-pixel-settings.php
@@ -402 +402 @@
+                // FIX: esc_html( $_GET["redirectscreen"] )   /* or esc_attr / wp_kses_post depending on context */
                 '<?php echo (isset($_GET["redirectscreen"]) && $_GET["redirectscreen"] == "productfeed") ? "1" : "0"; ?>';
```

### ⚪ XSS — `admin/partials/single-pixel-settings.php:404` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/single-pixel-settings.php
+++ b/admin/partials/single-pixel-settings.php
@@ -404 +404 @@
+                // FIX: esc_html( $_GET["subpage"] )   /* or esc_attr / wp_kses_post depending on context */
                 '<?php echo (isset($_GET["subpage"]) && $_GET["subpage"] == "gmcsettings") ? "1" : "0"; ?>';
```

### ⚪ XSS — `admin/partials/singlepixelsettings/metasettings.php:130` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/metasettings.php
+++ b/admin/partials/singlepixelsettings/metasettings.php
@@ -130 +130 @@
+                        // FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <select class="select2" id="fb_business_id" name="fb_business_id" style="width:100%" <?php echo isset($_GET['subscription_id']) ? '' : "disabled" ?>>
```

### ⚪ XSS — `admin/partials/singlepixelsettings/metasettings.php:157` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/metasettings.php
+++ b/admin/partials/singlepixelsettings/metasettings.php
@@ -157 +157 @@
+                        // FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <select class="select2" id="fb_catalog_id" name="fb_catalog_id" style="width:100%" <?php echo isset($_GET['subscription_id']) ? '' : "disabled" ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:conv_save_pixel_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax conv_save_pixel_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_feed_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_feed_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ee_feed_wise_product_sync_batch_wise`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ee_feed_wise_product_sync_batch_wise() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:conv_save_microsoft_ads_conversion`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax savemicrosoftadsconversions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:set_email_configurationGA4`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_email_configurationGA4() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:conv_create_ga4_custom_dimension`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax conv_create_ga4_custom_dimension() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data/class-tvc-ajax-file.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ee_save_feed_datasource`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ee_save_feed_datasource() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/class-conversios-footer.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-conversios-footer.php
+++ b/admin/partials/class-conversios-footer.php
@@ -97 +97 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     var screen_name = '<?php echo isset($_GET['page']) ? esc_js(sanitize_text_field(wp_unslash($_GET['page']))) : ''; ?>';
```

### ⚫ XSS — `admin/partials/productfeed/product-feed-list.php:570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/productfeed/product-feed-list.php
+++ b/admin/partials/productfeed/product-feed-list.php
@@ -570 +570 @@
+            // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url('admin.php?page=conversios-google-shopping-feed&subpage=gmc')); ?>" class="nav-tab <?php echo (!isset($_GET['subpage']) || $_GET['subpage'] === 'gmc') ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `admin/partials/productfeed/product-feed-list.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/productfeed/product-feed-list.php
+++ b/admin/partials/productfeed/product-feed-list.php
@@ -575 +575 @@
+            // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url('admin.php?page=conversios-google-shopping-feed&subpage=microsoft')); ?>" class="nav-tab <?php echo (isset($_GET['subpage']) && $_GET['subpage'] === 'microsoft') ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `admin/partials/productfeed/product-feed-list.php:580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/productfeed/product-feed-list.php
+++ b/admin/partials/productfeed/product-feed-list.php
@@ -580 +580 @@
+            // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url('admin.php?page=conversios-google-shopping-feed&subpage=tiktok')); ?>" class="nav-tab <?php echo (isset($_GET['subpage']) && $_GET['subpage'] === 'tiktok') ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `admin/partials/productfeed/product-feed-list.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/productfeed/product-feed-list.php
+++ b/admin/partials/productfeed/product-feed-list.php
@@ -585 +585 @@
+            // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url('admin.php?page=conversios-google-shopping-feed&subpage=meta')); ?>" class="nav-tab <?php echo (isset($_GET['subpage']) && $_GET['subpage'] === 'meta') ? 'nav-tab-active' : ''; ?>">
```

### ⚫ XSS — `admin/partials/singlepixelsettings/gmcsettings.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/gmcsettings.php
+++ b/admin/partials/singlepixelsettings/gmcsettings.php
@@ -171 +171 @@
+    // FIX: esc_html( $_GET['feedType'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="feedType" name="feedType" value="<?php echo isset($_GET['feedType']) && $_GET['feedType'] != '' ? esc_attr(sanitize_text_field(wp_unslash($_GET['feedType']))) : '' ?>" />
```

### ⚫ XSS — `admin/partials/singlepixelsettings/gmcsettings.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/gmcsettings.php
+++ b/admin/partials/singlepixelsettings/gmcsettings.php
@@ -482 +482 @@
+    // FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
     var get_sub = "<?php echo isset($_GET['subscription_id']) && $_GET['subscription_id'] !== '' ? esc_html(sanitize_text_field(wp_unslash($_GET['subscription_id']))) : '' ?>";
```

### ⚫ XSS — `admin/partials/singlepixelsettings/mmcsettings.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/mmcsettings.php
+++ b/admin/partials/singlepixelsettings/mmcsettings.php
@@ -263 +263 @@
+    // FIX: esc_html( $_GET['feedType'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="feedType" name="feedType" value="<?php echo isset($_GET['feedType']) && $_GET['feedType'] != '' ? esc_attr(sanitize_text_field(wp_unslash($_GET['feedType']))) : '' ?>" />
```

### ⚫ XSS — `admin/partials/singlepixelsettings/mmcsettings.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/singlepixelsettings/mmcsettings.php
+++ b/admin/partials/singlepixelsettings/mmcsettings.php
@@ -507 +507 @@
+    // FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
     var get_sub = "<?php echo isset($_GET['subscription_id']) && $_GET['subscription_id'] !== '' ? esc_html(sanitize_text_field(wp_unslash($_GET['subscription_id']))) : '' ?>";
```

### ⚫ XSS — `includes/data/class-tvc-ajax-file.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-tvc-ajax-file.php
+++ b/includes/data/class-tvc-ajax-file.php
@@ -357 +357 @@
+        // FIX: esc_html( $customObj )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode($customObj->add_survey_of_deactivate_plugin($caller, $post));
```

### ⚫ LFI — `includes/data/class-tvc-ajax-file.php:1438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-tvc-ajax-file.php
+++ b/includes/data/class-tvc-ajax-file.php
@@ -1438 +1438 @@
+                    // FIX: use an allowlist; validate_file($_POST['include']) and restrict to a known base dir
                     "include_product" => isset($_POST['include']) ? esc_sql(sanitize_text_field(wp_unslash($_POST['include']))) : '',
```

### ⚫ LFI — `includes/data/class-tvc-ajax-file.php:1471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-tvc-ajax-file.php
+++ b/includes/data/class-tvc-ajax-file.php
@@ -1471 +1471 @@
+                // FIX: use an allowlist; validate_file($_POST['include']) and restrict to a known base dir
                 "include_product" => esc_sql(sanitize_text_field(wp_unslash($_POST['include']))),
```

### ⚫ LFI — `includes/data/class-tvc-ajax-file.php:1500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-tvc-ajax-file.php
+++ b/includes/data/class-tvc-ajax-file.php
@@ -1500 +1500 @@
+                // FIX: use an allowlist; validate_file($_POST['include']) and restrict to a known base dir
                 "include" => isset($_POST['include']) ? esc_sql(sanitize_text_field(wp_unslash($_POST['include']))) : '',
```

---

```
======================================
Round Summary

Target:          enhanced-e-commerce-for-woocommerce-store
Version:         7.2.22
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 13
Root Cause:      require_once("singlepixelsettings/" . $subpage . '.php');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
