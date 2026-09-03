# Vulnerability Scan Report — `eu-order-withdrawal-button-for-woocommerce` v2.4.2

- Generated: 2026-09-03 22:55:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b229d6015ce6f4eee82ff784b7939ab7294ea6566fe565e99dfd239f700d4c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 SQLI — `src/Ajax.php:154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/src/Ajax.php
+++ b/src/Ajax.php
@@ -154 +154 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 $ids = $wpdb->get_col(
```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/WithdrawalTable.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/WithdrawalTable.php
+++ b/src/Admin/WithdrawalTable.php
@@ -277 +277 @@
+			// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr( $param ) . '" value="' . esc_attr( sanitize_text_field( wp_unslash( $_GET[ $param ] ) ) ) . '" >'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          eu-order-withdrawal-button-for-woocommerce
Version:         2.4.2
Finding:         sqli via wpdb->get_col
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $ids = $wpdb->get_col(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
