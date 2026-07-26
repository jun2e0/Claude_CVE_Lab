# Vulnerability Scan Report — `robokassa` v1.8.8

- Generated: 2026-07-26 12:49:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37fc87d042cec597289003144f6e13fb20519db2b468fd20e88c6669034dd99d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp_robokassa.php:901` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -901 +901 @@
+					// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 					error_log('REQUEST: ' . print_r($_REQUEST, true));
```

### 🟠 HEADER_INJECTION — `wp_robokassa.php:909` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -909 +909 @@
+			// FIX: strip CR/LF and sanitize before header( $_REQUEST['InvId'] )
 			header('Location:' . robokassa_payment_get_success_fail_url(get_option('robokassa_payment_SuccessURL'), $_REQUEST['InvId']));
```

### 🟠 HEADER_INJECTION — `wp_robokassa.php:914` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -914 +914 @@
+			// FIX: strip CR/LF and sanitize before header( $_REQUEST['InvId'] )
 			header('Location:' . robokassa_payment_get_success_fail_url(get_option('robokassa_payment_FailURL'), $_REQUEST['InvId']));
```

### 🟠 XSS — `wp_robokassa.php:917` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -917 +917 @@
+		// FIX: esc_html( $returner )   /* or esc_attr / wp_kses_post depending on context */
 		echo $returner;
```

## Cross-verified false positives

### ⚫ LFI — `wp_robokassa.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -864 +864 @@
+				// FIX: use an allowlist; validate_file($input_data) and restrict to a known base dir
 				$input_data = file_get_contents('php://input');
```

### ⚫ OPEN_REDIRECT — `wp_robokassa.php:909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -909 +909 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['InvId'], home_url() ) )
 			header('Location:' . robokassa_payment_get_success_fail_url(get_option('robokassa_payment_SuccessURL'), $_REQUEST['InvId']));
```

### ⚫ OPEN_REDIRECT — `wp_robokassa.php:914` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/wp_robokassa.php
+++ b/wp_robokassa.php
@@ -914 +914 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['InvId'], home_url() ) )
 			header('Location:' . robokassa_payment_get_success_fail_url(get_option('robokassa_payment_FailURL'), $_REQUEST['InvId']));
```

---

```
======================================
Round Summary

Target:          robokassa
Version:         1.8.8
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      error_log('REQUEST: ' . print_r($_REQUEST, true));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
