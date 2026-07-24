# Vulnerability Scan Report — `insert-php` v2.7.6

- Generated: 2026-07-24 11:01:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `76058c61334a7d47e7084a6c010e773cd9e3d31efeb06d62e7587671cb102ae8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/class.http.php:59` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class.http.php
+++ b/includes/class.http.php
@@ -59 +59 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_function_name ) + allowlist
 					return call_user_func( $sanitize_function_name, $source[ $param ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class.notices.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:winp_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/pages/class.snippet-library.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/class.snippet-library.php
+++ b/admin/pages/class.snippet-library.php
@@ -128 +128 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>"/>
```

---

```
======================================
Round Summary

Target:          insert-php
Version:         2.7.6
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      return call_user_func( $sanitize_function_name, $source[ $param ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
