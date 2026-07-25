# Vulnerability Scan Report — `parcelpanel` v4.5.8

- Generated: 2026-07-25 12:28:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f35b3fbade9a94965eb3ddd234aadcb7a4abc575694e161be6d3f68e8a9a8e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/ParcelPanel.php:1244` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ParcelPanel.php
+++ b/includes/ParcelPanel.php
@@ -1244 +1244 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $shipments )   /* never interpolate raw */
 $shipments = (array)$wpdb->get_results(
```

### 🔵 FILE_UPLOAD — `includes/Action/Upload.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Action/Upload.php
+++ b/includes/Action/Upload.php
@@ -38 +38 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $upload = wp_handle_upload( $import, $overrides );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ParcelPanel.php:1175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pp_version_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax version_upgrade_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ParcelPanel.php:1176` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pp_popup_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax popup_action_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ParcelPanel.php:1179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pp_live_chat_disable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax live_chat_disable_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/ParcelPanelFunction.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/ParcelPanelFunction.php
+++ b/includes/ParcelPanelFunction.php
@@ -71 +71 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = file_get_contents('php://input');
```

### ⚫ XSS — `includes/Action/ShopOrder.php:1971` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Action/ShopOrder.php
+++ b/includes/Action/ShopOrder.php
@@ -1971 +1971 @@
+                // FIX: esc_html( $_GET['_pp_shop_order_shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_attr(isset($_GET['_pp_shop_order_shipment_status']) ? selected($shipment_status['id'], wc_clean($_GET['_pp_shop_order_shipment_status']), false) : ''); // phpcs:ignore
```

### ⚫ XSS — `includes/Action/ShopOrder.php:1992` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Action/ShopOrder.php
+++ b/includes/Action/ShopOrder.php
@@ -1992 +1992 @@
+                // FIX: esc_html( $_GET['_pp_shop_order_shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_attr(isset($_GET['_pp_shop_order_shipment_status']) ? selected($shipment_status['id'], wc_clean($_GET['_pp_shop_order_shipment_status']), false) : ''); // phpcs:ignore
```

### ⚫ SQLI — `includes/Action/ShopOrder.php:2012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Action/ShopOrder.php
+++ b/includes/Action/ShopOrder.php
@@ -2012 +2012 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $order_ids )   /* never interpolate raw */
             $order_ids = $wpdb->get_col($wpdb->prepare("SELECT order_id FROM $TABLE_TRACKING_ITEMS WHERE `shipment_status` = %d", $_GET['_pp_shop_order_shipment_status']));
```

### ⚫ SQLI — `includes/Action/ShopOrder.php:2049` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Action/ShopOrder.php
+++ b/includes/Action/ShopOrder.php
@@ -2049 +2049 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $order_ids )   /* never interpolate raw */
             $order_ids = $wpdb->get_col($wpdb->prepare("SELECT order_id FROM $TABLE_TRACKING_ITEMS WHERE `shipment_status` = %d", $_GET['_pp_shop_order_shipment_status']));
```

### ⚫ XSS — `includes/ParcelPanel.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ParcelPanel.php
+++ b/includes/ParcelPanel.php
@@ -483 +483 @@
+                                // FIX: esc_html( $keyOrder )   /* or esc_attr / wp_kses_post depending on context */
                                 orderKey: '<?php echo esc_js($keyOrder); ?>',
```

### ⚫ XSS — `includes/views/home-page.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/home-page.php
+++ b/includes/views/home-page.php
@@ -16 +16 @@
-  const pp_auth_key = "<?php echo esc_js(wc_clean($_GET['auth_key'] ?? '')); // phpcs:ignore 
+  // FIX: esc_html( $_GET['auth_key'] )   /* or esc_attr / wp_kses_post depending on context */
+  const pp_auth_key = "<?php echo esc_js(wc_clean($_GET['auth_key'] ?? '')); // phpcs:ignore
```

### ⚫ XSS — `includes/views/shipments-page.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shipments-page.php
+++ b/includes/views/shipments-page.php
@@ -44 +44 @@
+      // FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
       <input type="hidden" name="status" value="<?php echo esc_attr($_REQUEST['status'] ?? ''); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          parcelpanel
Version:         4.5.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 8
Root Cause:      $shipments = (array)$wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
