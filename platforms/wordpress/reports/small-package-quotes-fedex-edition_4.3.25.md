# Vulnerability Scan Report — `small-package-quotes-fedex-edition` v4.3.25

- Generated: 2026-07-30 00:02:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c80294eefd022733ff34228f2b82d4f401d3c10851bbe05dd38f8de6364873c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 13 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 11 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `warehouse-dropship/wild-delivery.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild-delivery.php
+++ b/warehouse-dropship/wild-delivery.php
@@ -73 +73 @@
+// FIX: esc_html( $multi_warehouse_package_required )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $multi_warehouse_package_required; ?>
```

### 🟠 XSS — `warehouse-dropship/wild-delivery.php:209` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild-delivery.php
+++ b/warehouse-dropship/wild-delivery.php
@@ -209 +209 @@
+// FIX: esc_html( $multi_dropship_package_required )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $multi_dropship_package_required; ?>
```

### 🟠 SQLI — `warehouse-dropship/wild/includes/wild-delivery-save.php:449` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -449 +449 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE `" . $wpdb->prefix . "postmeta` SET `meta_value` = '' WHERE `meta_key` IN('_enable_dropship','_dropship_location') AND `post_id` IN ($post_id)");
```

### 🟡 SQLI — `warehouse-dropship/save_warehouse.php:133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -133 +133 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_warehouse )   /* never interpolate raw */
 $get_warehouse = $wpdb->get_results(
```

### 🟡 SQLI — `warehouse-dropship/save_warehouse.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -175 +175 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $warehous_list )   /* never interpolate raw */
 $warehous_list = $wpdb->get_results(
```

### 🟡 XSS — `warehouse-dropship/save_warehouse.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -194 +194 @@
+// FIX: esc_html( $qry )   /* or esc_attr / wp_kses_post depending on context */
 echo $qry;
```

### 🟡 SQLI — `warehouse-dropship/save_warehouse.php:217` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -217 +217 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_warehouse )   /* never interpolate raw */
 $get_warehouse = $wpdb->get_results(
```

### 🟡 SQLI — `warehouse-dropship/save_warehouse.php:259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -259 +259 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $warehous_list )   /* never interpolate raw */
 $warehous_list = $wpdb->get_results(
```

### 🟡 SQLI — `warehouse-dropship/save_warehouse.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -279 +279 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_post_id )   /* never interpolate raw */
 $get_post_id = $wpdb->get_results("SELECT group_concat(post_id) as post_ids_list FROM `" . $wpdb->prefix . "postmeta` WHERE `meta_key` = '_dropship_location' AND (`meta_value` LIKE '%" . $ser . "%' OR `meta_value` = '" . $dropship_id . "')");
```

### 🟡 XSS — `warehouse-dropship/save_warehouse.php:285` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/save_warehouse.php
+++ b/warehouse-dropship/save_warehouse.php
@@ -285 +285 @@
+// FIX: esc_html( $qry )   /* or esc_attr / wp_kses_post depending on context */
 echo $qry;
```

### 🟡 XSS — `warehouse-dropship/wild/dropship/dropship_template.php:295` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/dropship/dropship_template.php
+++ b/warehouse-dropship/wild/dropship/dropship_template.php
@@ -295 +295 @@
+// FIX: esc_html( $package_required )   /* or esc_attr / wp_kses_post depending on context */
 <h2 class="warehouse_heading pakage_notify_instore_dropship heading_right"><?php echo $package_required; ?></h2>
```

### 🟡 XSS — `warehouse-dropship/wild/dropship/dropship_template.php:336` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/dropship/dropship_template.php
+++ b/warehouse-dropship/wild/dropship/dropship_template.php
@@ -336 +336 @@
+// FIX: esc_html( $package_required )   /* or esc_attr / wp_kses_post depending on context */
 <h2 class="local-delivery-heading pakage_notify_local_dropship heading_right"><?php echo $package_required; ?></h2>
```

### 🟡 SQLI — `warehouse-dropship/wild/includes/wild-delivery-save.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -212 +212 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_warehouse )   /* never interpolate raw */
 $get_warehouse = $wpdb->get_results(
```

### 🟡 SQLI — `warehouse-dropship/wild/includes/wild-delivery-save.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -355 +355 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $get_dropship )   /* never interpolate raw */
 $get_dropship = $wpdb->get_results(
```

### 🟡 XSS — `warehouse-dropship/wild/warehouse/warehouse_template.php:282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/warehouse/warehouse_template.php
+++ b/warehouse-dropship/wild/warehouse/warehouse_template.php
@@ -282 +282 @@
+// FIX: esc_html( $package_required )   /* or esc_attr / wp_kses_post depending on context */
 <h2 class="warehouse_heading pakage_notify_instore_warehouse heading_right"><?php echo $package_required; ?></h2>
```

### 🟡 XSS — `warehouse-dropship/wild/warehouse/warehouse_template.php:322` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/warehouse/warehouse_template.php
+++ b/warehouse-dropship/wild/warehouse/warehouse_template.php
@@ -322 +322 @@
+// FIX: esc_html( $package_required )   /* or esc_attr / wp_kses_post depending on context */
 <h2 class="local-delivery-heading pakage_notify_local_warehouse heading_right"><?php echo $package_required; ?></h2>
```

### 🔵 SQLI — `warehouse-dropship/wild/includes/wild-delivery-save.php:445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 3 engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -445 +445 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $get_post_id )   /* never interpolate raw */
             $get_post_id = $wpdb->get_results("SELECT group_concat(post_id) as post_ids_list FROM `" . $wpdb->prefix . "postmeta` WHERE `meta_key` = '_dropship_location' AND (`meta_value` LIKE '%" . $ser . "%' OR `meta_value` = '" . $_POST['dropship_delete_id'] . "')");
```

### 🔵 SQLI — `warehouse-dropship/wild/includes/wild-delivery-save.php:481` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -481 +481 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $get_post_id )   /* never interpolate raw */
                     $get_post_id = $wpdb->get_results("SELECT group_concat(post_id) as post_ids_list FROM `" . $wpdb->prefix . "postmeta` WHERE `meta_key` = '_dropship_location' AND (`meta_value` LIKE '%" . $ser . "%' OR `meta_value` = '" . $dropship_id . "')");
```

### 🟣 BROKEN_ACCESS_CONTROL — `fedex_small_test_connection.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fedex_small_acct_reg_save_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax fedex_small_acct_reg_save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sm_save_warehouse`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler save_warehouse_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sm_delete_warehouse`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler delete_warehouse_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:199` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sm_save_dropship`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler save_dropship_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:267` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sm_delete_dropship`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler delete_dropship_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_save_warehouse`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_warehouse_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:182` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_delete_warehouse`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax delete_warehouse_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:198` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_save_dropship`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax save_dropship_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/save_warehouse.php:266` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_delete_dropship`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax delete_dropship_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/wild/includes/wild-delivery-save.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:en_fedex_small_wd_save_warehouse`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler save_warehouse_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `warehouse-dropship/wild/includes/wild-delivery-save.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:en_fedex_small_wd_save_warehouse`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_warehouse_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `shipping-rules/shipping-rules-save.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -80 +80 @@
+// FIX: esc_html( $shipping_rules_list )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($shipping_rules_list);
```

### ⚫ SSRF — `small-package-quotes-fedex-edition.php:1035` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/small-package-quotes-fedex-edition.php
+++ b/small-package-quotes-fedex-edition.php
@@ -1035 +1035 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### ⚫ XSS — `warehouse-dropship/wild/includes/wild-delivery-save.php:469` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/warehouse-dropship/wild/includes/wild-delivery-save.php
+++ b/warehouse-dropship/wild/includes/wild-delivery-save.php
@@ -469 +469 @@
+                // FIX: esc_html( $loc_type )   /* or esc_attr / wp_kses_post depending on context */
                 echo wp_json_encode(['error' => true, 'message' => "Please select at least one {$loc_type} to delete."]);
```

### ⚫ SQLI — `shipping-rules/shipping-rules-save.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -56 +56 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $get_shipping_rule )   /* never interpolate raw */
             $get_shipping_rule = $wpdb->get_results($wpdb->prepare("SELECT * FROM " . $wpdb->prefix . "eniture_fedex_small_shipping_rules WHERE name = %s", $data['name']));
```

### ⚫ XSS — `shipping-rules/shipping-rules-save.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shipping-rules/shipping-rules-save.php
+++ b/shipping-rules/shipping-rules-save.php
@@ -114 +114 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_json_encode($data);
```

---

```
======================================
Round Summary

Target:          small-package-quotes-fedex-edition
Version:         4.3.25
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 5
Root Cause:      <?php echo $multi_warehouse_package_required; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
