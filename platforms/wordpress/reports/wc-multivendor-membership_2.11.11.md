# Vulnerability Scan Report — `wc-multivendor-membership` v2.11.11

- Generated: 2026-07-22 09:42:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a8d5a41aedb3526e4f5afbdda61a504dd5e88a0b331d897013da3dfe22207f77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `controllers/wcfmvm-controller-memberships.php:146` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/wcfmvm-controller-memberships.php
+++ b/controllers/wcfmvm-controller-memberships.php
@@ -146 +146 @@
+// FIX: esc_html( $wcfm_memberships_json )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcfm_memberships_json;
```

### 🟡 XSS — `core/class-wcfmvm-ajax.php:923` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-ajax.php
+++ b/core/class-wcfmvm-ajax.php
@@ -923 +923 @@
+// FIX: esc_html( $store_slug )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"status": true, "store_slug": "' . $store_slug . '"}';
```

### 🟢 XSS — `core/class-wcfmvm-frontend.php:305` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-frontend.php
+++ b/core/class-wcfmvm-frontend.php
@@ -305 +305 @@
+// FIX: esc_html( $next_schedule )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="wcfmvm_next_renewal_display">' . date_i18n( wc_date_format(), $next_schedule ) . '</span>';
```

### 🟢 XSS — `core/class-wcfmvm-frontend.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-frontend.php
+++ b/core/class-wcfmvm-frontend.php
@@ -347 +347 @@
+// FIX: esc_html( $next_schedule )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="wcfmvm_next_renewal_display">' . date_i18n( wc_date_format(), $next_schedule ) . '</span>';
```

### 🟢 XSS — `core/class-wcfmvm-frontend.php:616` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-frontend.php
+++ b/core/class-wcfmvm-frontend.php
@@ -616 +616 @@
+// FIX: esc_html( $next_schedule )   /* or esc_attr / wp_kses_post depending on context */
 echo date_i18n( wc_date_format(), $next_schedule );
```

### 🟢 XSS — `core/class-wcfmvm-frontend.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-frontend.php
+++ b/core/class-wcfmvm-frontend.php
@@ -654 +654 @@
+// FIX: esc_html( $next_schedule )   /* or esc_attr / wp_kses_post depending on context */
 echo date_i18n( wc_date_format(), $next_schedule );
```

## Cross-verified false positives

### ⚫ XSS — `core/class-wcfmvm-ajax.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-ajax.php
+++ b/core/class-wcfmvm-ajax.php
@@ -286 +286 @@
+								// FIX: esc_html( $store_name )   /* or esc_attr / wp_kses_post depending on context */
 								<td><?php echo wp_kses_post($store_name); ?></td>
```

### ⚫ XSS — `core/class-wcfmvm-ajax.php:883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmvm-ajax.php
+++ b/core/class-wcfmvm-ajax.php
@@ -883 +883 @@
+			// FIX: esc_html( $user_phone )   /* or esc_attr / wp_kses_post depending on context */
 			echo '{"status": true, "message": "' . esc_html( sprintf( __( 'Verification code sent to your phone: %s.', 'wc-multivendor-membership' ), $user_phone ) ) . '"}';
```

---

```
======================================
Round Summary

Target:          wc-multivendor-membership
Version:         2.11.11
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      echo $wcfm_memberships_json;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
