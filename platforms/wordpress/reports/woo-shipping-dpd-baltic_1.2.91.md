# Vulnerability Scan Report — `woo-shipping-dpd-baltic` v1.2.91

- Generated: 2026-08-03 10:40:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32d42fcc607f3a591e25c68e9f5ffc69c17bee7233af84895cde1f8c98efbf3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/class-dpd.php:540` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd.php
+++ b/includes/class-dpd.php
@@ -540 +540 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $terminals )   /* never interpolate raw */
                 $terminals = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHERE company LIKE %s or city LIKE %s or street like %s or pcode like %s ORDER BY city", '%' . $wpdb->esc_like( $search_text ) . '%', $wpdb->esc_like( $search_text ) . '%', '%' . $wpdb->esc_like( $search_text ) . '%', '%' . $wpdb->esc_like( $search_text ) . '%'  );
```

### 🟢 SSRF — `admin/class-dpd-admin.php:181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $params)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-dpd-admin.php
+++ b/admin/class-dpd-admin.php
@@ -181 +181 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($post_url, $post_args);
```

### 🔵 DESERIALIZE — `includes/class-dpd-baltic-ajax.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd-baltic-ajax.php
+++ b/includes/class-dpd-baltic-ajax.php
@@ -146 +146 @@
+				// FIX: json_decode($warehouse_info) OR unserialize($warehouse_info, ['allowed_classes' => false])
 				$warehouse_info         = maybe_unserialize( get_option( $sanitize_dpd_warehouse ) );
```

### 🔵 DESERIALIZE — `includes/class-dpd-baltic-ajax.php:645` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd-baltic-ajax.php
+++ b/includes/class-dpd-baltic-ajax.php
@@ -645 +645 @@
+			// FIX: json_decode($warehouse_info) OR unserialize($warehouse_info, ['allowed_classes' => false])
 			$warehouse_info  = maybe_unserialize( get_option( wc_clean( wp_unslash( $_POST['dpd_warehouse'] ) ) ) ); // phpcs:ignore
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-dpd.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd.php
+++ b/includes/class-dpd.php
@@ -442 +442 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $terminals )   /* never interpolate raw */
             $terminals = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHERE country = %s AND (company like %s or city LIKE %s or street like %s or pcode like %s) AND status = 1 ORDER BY company LIMIT %d OFFSET %d", $country, '%' . $wpdb->esc_like( $search_value ) . '%', $wpdb->esc_like( $search_value ) . '%', '%' .$wpdb->esc_like( $search_value ) . '%', '%' . $wpdb->esc_like( $search_value ) . '%', $items_per_page, $offset ) );
```

### ⚫ SQLI — `includes/class-dpd.php:533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd.php
+++ b/includes/class-dpd.php
@@ -533 +533 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $terminals )   /* never interpolate raw */
                 $terminals = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHERE country = %s AND (company like %s or city LIKE %s or street like %s or pcode like %s)  ORDER BY city", $country, '%' . $wpdb->esc_like( $search_text ) . '%', $wpdb->esc_like( $search_text ) . '%', '%' . $wpdb->esc_like( $search_text ) . '%', '%' . $wpdb->esc_like( $search_text ) . '%') );
```

### ⚫ SQLI — `includes/class-dpd.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd.php
+++ b/includes/class-dpd.php
@@ -535 +535 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $terminals )   /* never interpolate raw */
                 $terminals = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHERE country = %s ORDER BY city", $country ) );
```

### ⚫ SQLI — `includes/class-dpd.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dpd.php
+++ b/includes/class-dpd.php
@@ -583 +583 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $terminal )   /* never interpolate raw */
             $terminal = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHERE parcelshop_id = %s", $value ) );
```

---

```
======================================
Round Summary

Target:          woo-shipping-dpd-baltic
Version:         1.2.91
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      $terminals = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}dpd_terminals WHE
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
