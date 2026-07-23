# Vulnerability Scan Report — `woocommerce-shipstation-integration` v5.3.0

- Generated: 2026-07-23 04:36:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86a81a31b7ee658639a399eb59b42df2c58ace865c6c1a1764d422910d85b1cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/api/requests/class-wc-shipstation-api-shipnotify.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/api/requests/class-wc-shipstation-api-shipnotify.php
+++ b/includes/api/requests/class-wc-shipstation-api-shipnotify.php
@@ -119 +119 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log( '$_REQUEST: ' . print_r( $obfuscated_request, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r --- Its needed for logging
```

### 🟠 XSS — `includes/api/requests/class-wc-shipstation-api-shipnotify.php:131` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/api/requests/class-wc-shipstation-api-shipnotify.php
+++ b/includes/api/requests/class-wc-shipstation-api-shipnotify.php
@@ -131 +131 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log( __( 'ShipNotify XML: ', 'woocommerce-shipstation-integration' ) . print_r( $shipstation_xml, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r --- Its needed for logging
```

## Cross-verified false positives

### ⚫ LFI — `includes/api/requests/class-wc-shipstation-api-shipnotify.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/requests/class-wc-shipstation-api-shipnotify.php
+++ b/includes/api/requests/class-wc-shipstation-api-shipnotify.php
@@ -94 +94 @@
+		// FIX: use an allowlist; validate_file($shipstation_xml) and restrict to a known base dir
 		$shipstation_xml    = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woocommerce-shipstation-integration
Version:         5.3.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $this->log( '$_REQUEST: ' . print_r( $obfuscated_request, true ) ); // phpcs:ign
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
