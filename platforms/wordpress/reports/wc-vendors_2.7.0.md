# Vulnerability Scan Report — `wc-vendors` v2.7.0

- Generated: 2026-07-25 01:40:40Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `34a3c599260ae54b6fa10255456e7b3c2242611091d0e8174ec47f5a8cadb5f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ LFI — `classes/gateways/PayPal_AdvPayments/PayPal_AP/classes/adaptivepayments-sdk/lib/auth/PPAuth.php:312` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/gateways/PayPal_AdvPayments/PayPal_AP/classes/adaptivepayments-sdk/lib/auth/PPAuth.php
+++ b/classes/gateways/PayPal_AdvPayments/PayPal_AP/classes/adaptivepayments-sdk/lib/auth/PPAuth.php
@@ -312 +312 @@
+						// FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
 						file_get_contents( self::$POST_INPUT )
```

### ⚪ LFI — `classes/gateways/PayPal_Masspay/api/lib/auth/PPAuth.php:334` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/gateways/PayPal_Masspay/api/lib/auth/PPAuth.php
+++ b/classes/gateways/PayPal_Masspay/api/lib/auth/PPAuth.php
@@ -334 +334 @@
+					// FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
 					file_get_contents( self::$POST_INPUT )
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/includes/class-wcv-order-data-synchronizer.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcv_dismiss_sync_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcv_dismiss_sync_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `classes/admin/class-wcv-commissions-csv-exporter.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/admin/class-wcv-commissions-csv-exporter.php
+++ b/classes/admin/class-wcv-commissions-csv-exporter.php
@@ -128 +128 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $max )   /* never interpolate raw */
 $max = $wpdb->get_var( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ SQLI — `classes/admin/class-wcv-commissions-csv-exporter.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/admin/class-wcv-commissions-csv-exporter.php
+++ b/classes/admin/class-wcv-commissions-csv-exporter.php
@@ -146 +146 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $commissions )   /* never interpolate raw */
 $commissions = $wpdb->get_results( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `classes/includes/api/admin/class-wcv-admin-api.php:1463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/includes/api/admin/class-wcv-admin-api.php
+++ b/classes/includes/api/admin/class-wcv-admin-api.php
@@ -1463 +1463 @@
+                                                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo wp_kses_post( nl2br( $message ) ); ?>
```

### ⚫ SQLI — `classes/includes/api/admin/class-wcv-reports-api.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/includes/api/admin/class-wcv-reports-api.php
+++ b/classes/includes/api/admin/class-wcv-reports-api.php
@@ -207 +207 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
             $count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT( report_key ) FROM {$table_name} WHERE report_date BETWEEN %s AND %s", $start_date, $end_date ) ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          wc-vendors
Version:         2.7.0
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      file_get_contents( self::$POST_INPUT )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
