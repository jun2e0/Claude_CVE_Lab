# Vulnerability Scan Report — `paytpv-for-woocommerce` v5.44

- Generated: 2026-07-28 01:02:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19a3e8034514d94782ae0fb5b8678a982fd1c328f4e043e571a079c07fb506ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/woocommerce-paytpv.php:895` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/inc/woocommerce-paytpv.php
+++ b/inc/woocommerce-paytpv.php
@@ -895 +895 @@
+									// FIX: esc_html( $order["order_id"] )   /* or esc_attr / wp_kses_post depending on context */
 									print "PAYCOMET OK TOKENIZATION UPDATE ORDER " . $order["order_id"] . ", idUserAnt: " . $old_id_user . ", idUserNew: " . $_REQUEST[ 'IdUser' ];
```

### 🟠 XSS — `inc/woocommerce-paytpv.php:925` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/inc/woocommerce-paytpv.php
+++ b/inc/woocommerce-paytpv.php
@@ -925 +925 @@
-									print "PAYCOMET OK TOKENIZATION REFUND " . $result["DS_ERROR_ID"];									
+									// FIX: esc_html( $result["DS_ERROR_ID"] )   /* or esc_attr / wp_kses_post depending on context */
+									print "PAYCOMET OK TOKENIZATION REFUND " . $result["DS_ERROR_ID"];
```

### 🟡 XSS — `template/myaccount/my-cards.php:93` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template/myaccount/my-cards.php
+++ b/template/myaccount/my-cards.php
@@ -93 +93 @@
+// FIX: esc_html( $salida )   /* or esc_attr / wp_kses_post depending on context */
 echo 'window.location.href="' . $salida . '";';
```

### ⚪ SQLI — `inc/woocommerce-paytpv.php:1221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/woocommerce-paytpv.php
+++ b/inc/woocommerce-paytpv.php
@@ -1221 +1221 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row( "SELECT count(*) as num_orders FROM $wpdb->posts
```

### ⚪ SQLI — `inc/woocommerce-paytpv.php:1239` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/woocommerce-paytpv.php
+++ b/inc/woocommerce-paytpv.php
@@ -1239 +1239 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row(
```

### ⚪ XSS — `inc/woocommerce-paytpv.php:1960` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/woocommerce-paytpv.php
+++ b/inc/woocommerce-paytpv.php
@@ -1960 +1960 @@
+				// FIX: esc_html( $card['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				print 		"<option value='".$card['id']."'>".$card["paytpv_cc"]. $card_desc. "</option>";
```

---

```
======================================
Round Summary

Target:          paytpv-for-woocommerce
Version:         5.44
Finding:         xss via print
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      print "PAYCOMET OK TOKENIZATION UPDATE ORDER " . $order["order_id"] . ", idUserA
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
