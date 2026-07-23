# Vulnerability Scan Report — `woocommerce-delivery-notes` v7.2.1

- Generated: 2026-07-23 07:44:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d47ff78762875e0a2d15d8fb51a18e3ae7b03327e4910960201b92429f5061e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/frontend/class-frontend.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/frontend/class-frontend.php
+++ b/includes/frontend/class-frontend.php
@@ -95 +95 @@
+		// FIX: esc_html( $_GET[ $endpoint ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( isset( $_GET[ $endpoint ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- frontend print endpoint, no nonce applicable
```

## Cross-verified false positives

### ⚫ XSS — `includes/frontend/class-frontend.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/class-frontend.php
+++ b/includes/frontend/class-frontend.php
@@ -292 +292 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		$type      = ! empty( $_REQUEST['print-order-type'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['print-order-type'] ) ) : null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- frontend print page, no nonce applicable
```

### ⚫ XSS — `includes/frontend/class-frontend.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/class-frontend.php
+++ b/includes/frontend/class-frontend.php
@@ -293 +293 @@
+		// FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
 		$email     = ! empty( $_REQUEST['print-order-email'] ) ? sanitize_email( wp_unslash( $_REQUEST['print-order-email'] ) ) : null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          woocommerce-delivery-notes
Version:         7.2.1
Finding:         xss via print
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      if ( isset( $_GET[ $endpoint ] ) ) { // phpcs:ignore WordPress.Security.NonceVer
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
