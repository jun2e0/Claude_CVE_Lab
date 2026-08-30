# Vulnerability Scan Report — `revenue` v2.2.13

- Generated: 2026-08-30 23:35:02Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ec7bdb2132e112690dc8a63831c0c49501e0c8209daf19db3e331fe0566795b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/durbin/class-durbin-client.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/durbin/class-durbin-client.php
+++ b/includes/durbin/class-durbin-client.php
@@ -52 +52 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟢 PLUGIN_INSTALL — `includes/durbin/class-xpo.php:361` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $name)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/durbin/class-xpo.php
+++ b/includes/durbin/class-xpo.php
@@ -361 +361 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 activate_plugin( $plugin_slug . '/' . $plugin_slug . '.php' );
```

### 🟢 PLUGIN_INSTALL — `includes/durbin/class-xpo.php:417` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $plugin/$slug)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/durbin/class-xpo.php
+++ b/includes/durbin/class-xpo.php
@@ -417 +417 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 activate_plugin( $plugin );
```

### ⚪ SQLI — `includes/rest-api/class-revenue-campaign-rest-controller.php:1382` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/class-revenue-campaign-rest-controller.php
+++ b/includes/rest-api/class-revenue-campaign-rest-controller.php
@@ -1382 +1382 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_rows )   /* never interpolate raw */
 		$order_rows = $wpdb->get_results( $this->get_order_stats_sql( 'campaign_date', $campaign_ids ) ); //phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/campaigns/class-revenue-stock-scarcity.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_product_views`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler update_product_views_ajax() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/campaigns/class-revenue-stock-scarcity.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_product_views`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_product_views_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-revenue-analytics.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in track_checkout_page_view - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-revenue-campaign.php:2309` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in woocommerce_check_cart_items - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-revenue-ajax.php:795` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_to_cart is [PUBLIC | HIGH] with guard=revenue-add-to-cart and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-revenue-ajax.php:1333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_bundle_to_cart is [PUBLIC | HIGH] with guard=revenue-add-to-cart and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-revenue-ajax.php:1474` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler close_popup is [PUBLIC | HIGH] with guard=revenue-add-to-cart and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-revenue-ajax.php:1493` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler count_impression is [PUBLIC | HIGH] with guard=revenue-add-to-cart and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/campaigns/class-revenue-next-order-coupon.php:985` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/campaigns/class-revenue-next-order-coupon.php
+++ b/includes/campaigns/class-revenue-next-order-coupon.php
@@ -985 +985 @@
+											// FIX: esc_html( $coupon_code )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo esc_html( $coupon_code ); ?>
```

### ⚫ XSS — `includes/campaigns/class-revenue-next-order-coupon.php:1064` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/campaigns/class-revenue-next-order-coupon.php
+++ b/includes/campaigns/class-revenue-next-order-coupon.php
@@ -1064 +1064 @@
+														// FIX: esc_html( $coupon_code )   /* or esc_attr / wp_kses_post depending on context */
 														<?php echo esc_html( $coupon_code ); ?>
```

### ⚫ XSS — `includes/campaigns/class-revenue-next-order-coupon.php:1103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/campaigns/class-revenue-next-order-coupon.php
+++ b/includes/campaigns/class-revenue-next-order-coupon.php
@@ -1103 +1103 @@
+													// FIX: esc_html( $coupon_code )   /* or esc_attr / wp_kses_post depending on context */
 													<?php echo esc_html( $coupon_code ); ?>
```

---

```
======================================
Round Summary

Target:          revenue
Version:         2.2.13
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 3
Root Cause:      wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
