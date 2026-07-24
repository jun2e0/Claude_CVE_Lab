# Vulnerability Scan Report — `ultimate-woocommerce-auction` v2.5.4

- Generated: 2026-07-24 18:24:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac1b27663f771a6d790c43d87695cbcb8ac9590707d73c0b104b28233165af9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-uwa-front.php:186` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_live_stutus_auction`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler uwa_get_live_stutus_auction_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uwaajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/admin/class-uwa-admin.php:1206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uwa-admin.php
+++ b/includes/admin/class-uwa-admin.php
@@ -1206 +1206 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("DELETE FROM  {$wpdb->prefix}woo_ua_auction_log WHERE id= %d", absint($_POST["logid"])));
```

### ⚫ SQLI — `includes/admin/class-uwa-admin.php:1214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uwa-admin.php
+++ b/includes/admin/class-uwa-admin.php
@@ -1214 +1214 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->prefix}woo_ua_auction_log WHERE id= %d", absint($_POST["logid"])));
```

### ⚫ SQLI — `includes/admin/class-uwa-admin.php:1216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uwa-admin.php
+++ b/includes/admin/class-uwa-admin.php
@@ -1216 +1216 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->prefix}woo_ua_auction_log WHERE id= %d", absint($_POST["logid"])));
```

### ⚫ XSS — `includes/class-uwa-front.php:1111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-uwa-front.php
+++ b/includes/class-uwa-front.php
@@ -1111 +1111 @@
+			// FIX: esc_html( $auction_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="redirect" value="' . esc_url( $auction_url ) . '" >';
```

### ⚫ XSS — `includes/class-uwa-front.php:1153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-uwa-front.php
+++ b/includes/class-uwa-front.php
@@ -1153 +1153 @@
+			// FIX: esc_html( $auction_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="redirect" value="' . esc_url( $auction_url ) . '" >';
```

### ⚫ SQLI — `includes/uwa-misc-functions.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/uwa-misc-functions.php
+++ b/includes/uwa-misc-functions.php
@@ -243 +243 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $query_bidders )   /* never interpolate raw */
 		$query_bidders = $wpdb->get_results($wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woo_ua_auction_log WHERE auction_id = %d ORDER BY date DESC", absint( $_POST['auction_id'] ) ) );
```

### ⚫ SQLI — `includes/uwa-misc-functions.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/uwa-misc-functions.php
+++ b/includes/uwa-misc-functions.php
@@ -249 +249 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $query_bidders )   /* never interpolate raw */
 		$query_bidders = $wpdb->get_results($wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woo_ua_auction_log WHERE auction_id = %d ORDER BY date DESC LIMIT 2", absint( $_POST['auction_id'] )) );
```

---

```
======================================
Round Summary

Target:          ultimate-woocommerce-auction
Version:         2.5.4
Finding:         broken_access_control via unauth-ajax:get_live_stutus_auction
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 7
Root Cause:      get_live_stutus_auction -> uwa_get_live_stutus_auction_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
