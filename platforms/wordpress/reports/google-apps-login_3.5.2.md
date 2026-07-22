# Vulnerability Scan Report — `google-apps-login` v3.5.2

- Generated: 2026-07-22 09:39:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5383acd9b1e8cd8636da9f9e79c82a7d436f3366849784accfe66cc0b2244e55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/core_google_apps_login.php:1009` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/core_google_apps_login.php
+++ b/core/core_google_apps_login.php
@@ -1009 +1009 @@
+			// FIX: esc_html( $error_code )   /* or esc_attr / wp_kses_post depending on context */
 			$error_code    = wp_unslash( $_REQUEST['error_code'] ); // WPCS: XSS ok array sanitized below when echo'd.
```

### 🟠 XSS — `core/core_google_apps_login.php:1010` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/core_google_apps_login.php
+++ b/core/core_google_apps_login.php
@@ -1010 +1010 @@
+			// FIX: esc_html( $error_setting )   /* or esc_attr / wp_kses_post depending on context */
 			$error_setting = wp_unslash( $_REQUEST['error_setting'] ); // WPCS: XSS ok  array sanitized below when echo'd.
```

## Cross-verified false positives

### ⚫ XSS — `core/core_google_apps_login.php:1017` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/core_google_apps_login.php
+++ b/core/core_google_apps_login.php
@@ -1017 +1017 @@
+							// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							<strong><?php echo esc_html( htmlentities2( $this->get_error_string( $error_setting[ $i ] . '|' . $error_code[ $i ] ) ) ); ?></strong>
```

---

```
======================================
Round Summary

Target:          google-apps-login
Version:         3.5.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $error_code    = wp_unslash( $_REQUEST['error_code'] ); // WPCS: XSS ok array sa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
