# Vulnerability Scan Report — `depay-payments-for-woocommerce` v3.0.7

- Generated: 2026-10-07 22:34:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e8c2d1e912a9a99d4dc89523f0e9a49922d9be353600998a8dd4495f17381e6f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🧭 sweep_review | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/class-depay-wc-payments-rest.php:486` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -486 +486 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $failed_reason )   /* never interpolate raw */
 			$failed_reason = $wpdb->get_var(
```

### ⚪ SQLI — `includes/class-depay-wc-payments-rest.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -105 +105 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $checkout_id )   /* never interpolate raw */
 		$checkout_id = $wpdb->get_var(
```

### ⚪ SQLI — `includes/class-depay-wc-payments-rest.php:345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -345 +345 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $tracking_uuid )   /* never interpolate raw */
 			$tracking_uuid = $wpdb->get_var(
```

### ⚪ SQLI — `includes/class-depay-wc-payments-rest.php:750` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -750 +750 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
 		$status = $wpdb->get_var(
```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-depay-wc-payments-rest.php:133` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST depay/wc /checkouts/(?P<id>[\w-]+)/track -> track_payment`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST depay/wc /checkouts/(?P<id>[\w-]+)/track reaches track_payment() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-depay-wc-payments-rest.php:328` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST depay/wc /release -> check_release`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST depay/wc /release reaches check_release() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-depay-wc-payments-rest.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -362 +362 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get( 'https://public.depay.com/payments/' . $tracking_uuid );
```

### ⚫ SQLI — `includes/class-depay-wc-payments-rest.php:692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -692 +692 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $transactions )   /* never interpolate raw */
 				$transactions = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}wc_depay_transactions WHERE status = 'PENDING' OR status = 'VALIDATING' ORDER BY {$orderby_sql} LIMIT %d OFFSET %d", $limit, $offset ) );
```

### ⚫ SQLI — `includes/class-depay-wc-payments-rest.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -700 +700 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $transactions )   /* never interpolate raw */
 				$transactions = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}wc_depay_transactions WHERE ( order_id LIKE %s OR transaction_id LIKE %s OR sender_id LIKE %s ) AND status = 'PENDING' OR status = 'VALIDATING' ORDER BY {$orderby_sql} LIMIT %d OFFSET %d", $search, $search, $search, $limit, $offset ) );
```

### ⚫ SQLI — `includes/class-depay-wc-payments-rest.php:711` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -711 +711 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $transactions )   /* never interpolate raw */
 				$transactions = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}wc_depay_transactions WHERE status != 'PENDING' AND status != 'VALIDATING' ORDER BY {$orderby_sql} LIMIT %d OFFSET %d", $limit, $offset ) );
```

### ⚫ SQLI — `includes/class-depay-wc-payments-rest.php:719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-depay-wc-payments-rest.php
+++ b/includes/class-depay-wc-payments-rest.php
@@ -719 +719 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $transactions )   /* never interpolate raw */
 				$transactions = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}wc_depay_transactions WHERE ( order_id LIKE %s OR transaction_id LIKE %s OR sender_id LIKE %s ) AND status != 'PENDING' AND status != 'VALIDATING' ORDER BY {$orderby_sql} LIMIT %d OFFSET %d", $search, $search, $search, $limit, $offset ) );
```

---

```
======================================
Round Summary

Target:          depay-payments-for-woocommerce
Version:         3.0.7
Finding:         sqli via wpdb->get_var
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      $failed_reason = $wpdb->get_var(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
