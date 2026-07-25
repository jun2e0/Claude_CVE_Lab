# Vulnerability Scan Report — `paymob-for-woocommerce` v4.1.8

- Generated: 2026-07-25 06:24:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17e031a33ddce42fda205ba835c7ad336d0e8864050c9815447b927fb8bc6917`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/paymob-for-woocommerce.php:805` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/paymob-for-woocommerce.php
+++ b/src/paymob-for-woocommerce.php
@@ -805 +805 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		Paymob::addLogs( "1", WC_LOG_DIR . 'paymob-pixel.log', ' --------- GET'.print_r($_GET,1));
```

### 🟠 XSS — `src/paymob-for-woocommerce.php:806` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/paymob-for-woocommerce.php
+++ b/src/paymob-for-woocommerce.php
@@ -806 +806 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		Paymob::addLogs( "1", WC_LOG_DIR . 'paymob-pixel.log', ' --------- POST'.print_r($_POST,1));
```

## Cross-verified false positives

### ⚫ LFI — `src/paymob-for-woocommerce.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/paymob-for-woocommerce.php
+++ b/src/paymob-for-woocommerce.php
@@ -68 +68 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          paymob-for-woocommerce
Version:         4.1.8
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      Paymob::addLogs( "1", WC_LOG_DIR . 'paymob-pixel.log', ' --------- GET'.print_r(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
