# Vulnerability Scan Report — `dhl-for-woocommerce` v4.0.1

- Generated: 2026-07-25 12:12:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dbf5a5e1811f6cfadb380a446d2882b3517b88a9c786f890208408f0a70d86ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-pr-dhl-wc-order-deutsche-post.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/class-pr-dhl-wc-order-deutsche-post.php
+++ b/includes/class-pr-dhl-wc-order-deutsche-post.php
@@ -115 +115 @@
+			// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $i ) . '" ' . selected( $selected, $i, false ) . '>' . esc_attr( $i ) . '</option>';
```

### 🟡 LFI — `includes/class-pr-dhl-wc-order-internetmarke.php:952` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-pr-dhl-wc-order-internetmarke.php
+++ b/includes/class-pr-dhl-wc-order-internetmarke.php
@@ -952 +952 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
```

### 🟢 RCE — `includes/Utils/Args_Parser.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $s_scheme)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Args_Parser.php
+++ b/includes/Utils/Args_Parser.php
@@ -69 +69 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $s_scheme['validate'] ) + allowlist
 call_user_func_array( $s_scheme['validate'], array( $value, $args, $scheme ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pr-dhl-wc-notice-legacy-parcel.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dhl_legacy_parcel_dismiss_migrate_notice_forever`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice_forever() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/abstract-pr-dhl-wc-order.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-pr-dhl-wc-order.php
+++ b/includes/abstract-pr-dhl-wc-order.php
@@ -183 +183 @@
+				// FIX: esc_html( $print_button )   /* or esc_attr / wp_kses_post depending on context */
 				$print_button = '<a href="' . $this->get_download_label_url( $order_id ) . '" id="dhl-label-print" class="button button-primary" download target="_blank">' . esc_html__( 'Download Label', 'dhl-for-woocommerce' ) . '</a>';
```

### ⚫ XSS — `includes/abstract-pr-dhl-wc-order.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-pr-dhl-wc-order.php
+++ b/includes/abstract-pr-dhl-wc-order.php
@@ -187 +187 @@
+					// FIX: esc_html( $return_label_button )   /* or esc_attr / wp_kses_post depending on context */
 					$return_label_button = '<a href="' . esc_url( $this->get_download_return_label_url( $order_id ) ) . '" id="dhl-return-label-print" class="dhl-return-label-link" download target="_blank">' . esc_html__( 'Download Return Label', 'dhl-for-woocommerce' ) . '</a>';
```

### ⚫ XSS — `includes/class-pr-dhl-wc-order-deutsche-post.php:909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-pr-dhl-wc-order-deutsche-post.php
+++ b/includes/class-pr-dhl-wc-order-deutsche-post.php
@@ -909 +909 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $this->get_order_status_text( $order_id, esc_html( $status ) ) );
```

---

```
======================================
Round Summary

Target:          dhl-for-woocommerce
Version:         4.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      echo '<option value="' . esc_attr( $i ) . '" ' . selected( $selected, $i, false 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
