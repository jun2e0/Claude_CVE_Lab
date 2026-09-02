# Vulnerability Scan Report — `pensopay-payments-v2` v2.1.6

- Generated: 2026-09-02 06:08:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fc50ea255ce6b7451479dd4a73f79f7a915f6d33608fdfe4c53a6cd9688d732b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/methods/abstract.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/methods/abstract.php
+++ b/includes/methods/abstract.php
@@ -185 +185 @@
+			// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 			Pensopay_Payments_V2_Logger::log( 'Invalid callback received' . print_r( $body, true ) );
```

## Cross-verified false positives

### ⚫ LFI — `includes/methods/abstract.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/methods/abstract.php
+++ b/includes/methods/abstract.php
@@ -182 +182 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

### ⚫ OPEN_REDIRECT — `includes/admin/order-table/order-table-transaction-data.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/order-table/order-table-transaction-data.php
+++ b/includes/admin/order-table/order-table-transaction-data.php
@@ -175 +175 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_url( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' );
```

### ⚫ OPEN_REDIRECT — `includes/admin/order-table/order-table-transaction-data.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/order-table/order-table-transaction-data.php
+++ b/includes/admin/order-table/order-table-transaction-data.php
@@ -207 +207 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_url( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' );
```

---

```
======================================
Round Summary

Target:          pensopay-payments-v2
Version:         2.1.6
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      Pensopay_Payments_V2_Logger::log( 'Invalid callback received' . print_r( $body, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
