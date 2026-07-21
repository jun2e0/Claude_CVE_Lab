# Vulnerability Scan Report — `learning-management-system` v2.3.2

- Generated: 2026-07-20 15:19:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `100413491cd49871b2042b920aa549238d970cd696a5b9c356805f835cdbfe83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `addons/lemon-squeezy-integration/LemonSqueezyIntegrationAddon.php:363` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/addons/lemon-squeezy-integration/LemonSqueezyIntegrationAddon.php
+++ b/addons/lemon-squeezy-integration/LemonSqueezyIntegrationAddon.php
@@ -363 +363 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload   = @file_get_contents( 'php://input' ); // phpcs:ignore
```

### 🟠 LFI — `addons/mollie/MollieAddon.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/addons/mollie/MollieAddon.php
+++ b/addons/mollie/MollieAddon.php
@@ -90 +90 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### 🟠 LFI — `addons/stripe/StripeAddon.php:873` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/addons/stripe/StripeAddon.php
+++ b/addons/stripe/StripeAddon.php
@@ -873 +873 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

### 🟠 HEADER_INJECTION — `includes/Helper/core.php:2608` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/Helper/core.php
+++ b/includes/Helper/core.php
@@ -2608 +2608 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 HEADER_INJECTION — `includes/Helper/core.php:2610` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/Helper/core.php
+++ b/includes/Helper/core.php
@@ -2610 +2610 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, ' ', time() - YEAR_IN_SECONDS, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### ⚪ RCE — `includes/Gateways/Paypal/IpnHandler.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Gateways/Paypal/IpnHandler.php
+++ b/includes/Gateways/Paypal/IpnHandler.php
@@ -99 +99 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 				call_user_func( array( $this, 'payment_status_' . $posted['payment_status'] ), $order, $posted );
```

### ⚪ XSS — `includes/Helper/core.php:5739` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Helper/core.php
+++ b/includes/Helper/core.php
@@ -5739 +5739 @@
+		// FIX: esc_html( $values )   /* or esc_attr / wp_kses_post depending on context */
 		echo masteriyo_get_query_string_form_fields( $values, $exclude, $current_key ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `addons/certificate/CertificateAddon.php:1092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/addons/certificate/CertificateAddon.php
+++ b/addons/certificate/CertificateAddon.php
@@ -1092 +1092 @@
+		// FIX: sanitize_file_name( basename( $pdf_path ) ) + base-dir containment check
 		if ( false === file_put_contents( $pdf_path, $pdf_data ) ) {
```

---

```
======================================
Round Summary

Target:          learning-management-system
Version:         2.3.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $payload   = @file_get_contents( 'php://input' ); // phpcs:ignore
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
