# Vulnerability Scan Report — `woo-redsys-gateway-light` v7.0.2

- Generated: 2026-07-26 15:07:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa0929fc6bded3046f5994b7374507c074d6f2e689bbf6316b3d9c6c535f6c3c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/class-wc-gateway-bizum-redsys.php:969` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-bizum-redsys.php
+++ b/classes/class-wc-gateway-bizum-redsys.php
@@ -969 +969 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log->add( 'bizumredsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-bizum-redsys.php:1059` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-bizum-redsys.php
+++ b/classes/class-wc-gateway-bizum-redsys.php
@@ -1059 +1059 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->log->add( 'bizumredsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-googlepay-redirection-redsys.php:800` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-googlepay-redirection-redsys.php
+++ b/classes/class-wc-gateway-googlepay-redirection-redsys.php
@@ -800 +800 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log->add( 'googlepayredirecredsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-googlepay-redirection-redsys.php:894` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-googlepay-redirection-redsys.php
+++ b/classes/class-wc-gateway-googlepay-redirection-redsys.php
@@ -894 +894 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->log->add( 'googlepayredirecredsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-inespay-redsys.php:527` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-inespay-redsys.php
+++ b/classes/class-wc-gateway-inespay-redsys.php
@@ -527 +527 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->log->add( 'inespayredsys', 'Callback payload: ' . print_r( $data, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-redsys.php:833` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-redsys.php
+++ b/classes/class-wc-gateway-redsys.php
@@ -833 +833 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log->add( 'redsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `classes/class-wc-gateway-redsys.php:884` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-redsys.php
+++ b/classes/class-wc-gateway-redsys.php
@@ -884 +884 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->log->add( 'redsys', 'HTTP Notification received: ' . print_r( $_POST, true ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `docs/inespay-payment/inespay.php:136` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/docs/inespay-payment/inespay.php
+++ b/docs/inespay-payment/inespay.php
@@ -136 +136 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         $this->log('$_GET: ' . print_r($_GET, true));
```

### 🟠 XSS — `docs/inespay-payment/inespay.php:137` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/docs/inespay-payment/inespay.php
+++ b/docs/inespay-payment/inespay.php
@@ -137 +137 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         $this->log('$_POST keys: ' . print_r(array_keys($_POST), true));
```

## Cross-verified false positives

### ⚫ LFI — `classes/class-wc-gateway-inespay-redsys.php:461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-inespay-redsys.php
+++ b/classes/class-wc-gateway-inespay-redsys.php
@@ -461 +461 @@
+			// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 			$raw_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woo-redsys-gateway-light
Version:         7.0.2
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $this->log->add( 'bizumredsys', 'HTTP Notification received: ' . print_r( $_POST
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
