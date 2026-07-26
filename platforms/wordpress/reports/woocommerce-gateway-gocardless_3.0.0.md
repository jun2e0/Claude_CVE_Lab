# Vulnerability Scan Report — `woocommerce-gateway-gocardless` v3.0.0

- Generated: 2026-07-26 14:11:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a94616e635aa195c192396004cddadd98d53478865aa07d1f834572a881418a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-wc-gocardless-api.php:166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $endpoint)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-api.php
+++ b/includes/class-wc-gocardless-api.php
@@ -166 +166 @@
+// FIX: esc_html( $args['method'] )   /* or esc_attr / wp_kses_post depending on context */
 wc_gocardless()->log( sprintf( '%s - %s %s with params: \'%s\'', __METHOD__, $args['method'], $url, print_r( $args['body'], true ) ) ); //phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟢 SSRF — `includes/class-wc-gocardless-api.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-api.php
+++ b/includes/class-wc-gocardless-api.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_request( $url, $args );
```

### 🟢 XSS — `includes/class-wc-gocardless-api.php:180` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $endpoint)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-api.php
+++ b/includes/class-wc-gocardless-api.php
@@ -180 +180 @@
+// FIX: esc_html( $resp )   /* or esc_attr / wp_kses_post depending on context */
 wc_gocardless()->log( sprintf( '%s - Failed to decode JSON resp %s', __METHOD__, print_r( wp_remote_retrieve_body( $resp ), true ) ) ); //phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟢 XSS — `includes/class-wc-gocardless-api.php:185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $endpoint)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-api.php
+++ b/includes/class-wc-gocardless-api.php
@@ -185 +185 @@
+// FIX: esc_html( $parsed_resp['error'] )   /* or esc_attr / wp_kses_post depending on context */
 wc_gocardless()->log( sprintf( '%s - GoCardless responded with error: %s', __METHOD__, print_r( $parsed_resp['error'], true ) ) ); //phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟢 XSS — `includes/class-wc-gocardless-gateway.php:1823` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-gateway.php
+++ b/includes/class-wc-gocardless-gateway.php
@@ -1823 +1823 @@
+// FIX: esc_html( $payload )   /* or esc_attr / wp_kses_post depending on context */
 wc_gocardless()->log( sprintf( '%s - Handling webhook. Payload: %s', __METHOD__, print_r( $payload, true ) ) );
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-gocardless-gateway.php:1805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gocardless-gateway.php
+++ b/includes/class-wc-gocardless-gateway.php
@@ -1805 +1805 @@
+		// FIX: use an allowlist; validate_file($raw_payload) and restrict to a known base dir
 		$raw_payload = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woocommerce-gateway-gocardless
Version:         3.0.0
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      wc_gocardless()->log( sprintf( '%s - %s %s with params: \'%s\'', __METHOD__, $ar
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
