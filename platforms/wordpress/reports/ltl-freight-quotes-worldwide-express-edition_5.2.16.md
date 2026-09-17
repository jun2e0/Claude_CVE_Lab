# Vulnerability Scan Report — `ltl-freight-quotes-worldwide-express-edition` v5.2.16

- Generated: 2026-09-17 10:18:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e4ded9ebe45c5b9353200ad33e8d751d5d39ad64b1ea9c47e1a5ebfc22868d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `ltl_tab_class_woocommrece.php:901` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/ltl_tab_class_woocommrece.php
+++ b/ltl_tab_class_woocommrece.php
@@ -901 +901 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 if (isset($_POST[$field])) update_option($field, sanitize_text_field( wp_unslash($_POST[$field]) ));
```

### 🟢 SQLI — `db/woocommrecefreight_db.php:299` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $address)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/db/woocommrecefreight_db.php
+++ b/db/woocommrecefreight_db.php
@@ -299 +299 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $addresses )   /* never interpolate raw */
 $addresses = $wpdb->get_results("SELECT id, city as senderCity, state as senderState, zip as senderZip, country as senderCountryCode FROM " . $wpdb->prefix . "warehouse", ARRAY_A);
```

### 🟢 SQLI — `db/woocommrecefreight_db.php:360` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $address)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/db/woocommrecefreight_db.php
+++ b/db/woocommrecefreight_db.php
@@ -360 +360 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $addresses )   /* never interpolate raw */
 $addresses = $wpdb->get_results("SELECT id, city as senderCity, state as senderState, zip as senderZip, country as senderCountryCode FROM " . $wpdb->prefix . "warehouse", ARRAY_A);
```

### 🔶 BROKEN_ACCESS_CONTROL — `order/rates/order-rates.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler eniture_calculate_shipping_rates_admin is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_eniture_calculate_shipping_rates_admin and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `order\rates\order-rates.php:28` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_eniture_calculate_shipping_rates_admin -> eniture_calculate_shipping_rates_admin`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_eniture_calculate_shipping_rates_admin reaches eniture_calculate_shipping_rates_admin() with NO authorization guard, and that path touches backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `fdo/en-coupon-api.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fdo/en-coupon-api.php
+++ b/fdo/en-coupon-api.php
@@ -73 +73 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### ⚫ XSS — `shipping-rules/shipping-rules-save.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -91 +91 @@
+// FIX: esc_html( $shipping_rules_list )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($shipping_rules_list);
```

### ⚫ SQLI — `shipping-rules/shipping-rules-save.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -67 +67 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $get_shipping_rule )   /* never interpolate raw */
             $get_shipping_rule = $wpdb->get_results($wpdb->prepare("SELECT * FROM " . $wpdb->prefix . "eniture_wwe_ltl_shipping_rules WHERE name = %s", $data['name']));
```

### ⚫ XSS — `shipping-rules/shipping-rules-save.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -127 +127 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_json_encode($data);
```

---

```
======================================
Round Summary

Target:          ltl-freight-quotes-worldwide-express-edition
Version:         5.2.16
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      if (isset($_POST[$field])) update_option($field, sanitize_text_field( wp_unslash
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
