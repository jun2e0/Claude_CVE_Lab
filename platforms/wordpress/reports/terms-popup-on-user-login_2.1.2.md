# Vulnerability Scan Report — `terms-popup-on-user-login` v2.1.2

- Generated: 2026-08-21 05:44:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `341623fb9fe06b15b751fcfe4240cd922e6493151ea7ec91e481cf79727f3adc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `service/class-terms-popup-userstate-serivce.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $old_user_state_model/$user_state_model)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/service/class-terms-popup-userstate-serivce.php
+++ b/service/class-terms-popup-userstate-serivce.php
@@ -213 +213 @@
+// FIX: esc_html( $old_user_state_model )   /* or esc_attr / wp_kses_post depending on context */
 error_log('TPUL_Terms_Userstate_Service::old_record: ' . print_r($old_user_state_model, true));
```

### 🟢 XSS — `service/class-terms-popup-userstate-serivce.php:305` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $user_state_model)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/service/class-terms-popup-userstate-serivce.php
+++ b/service/class-terms-popup-userstate-serivce.php
@@ -305 +305 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 error_log('Data to insert: ' . print_r($data, true));
```

### 🔵 HEADER_INJECTION — `includes/class-terms-popup-on-user-login-restapi.php:1523` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-terms-popup-on-user-login-restapi.php
+++ b/includes/class-terms-popup-on-user-login-restapi.php
@@ -1523 +1523 @@
+        // FIX: strip CR/LF and sanitize before header( $target_user_id )
         header('Content-Disposition: attachment; filename="user-history-' . $target_user_id . '-' . date('Y-m-d-His') . '.csv"');
```

### 🔶 FILE_UPLOAD — `includes/class-terms-popup-on-user-login-wootagger.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in log_cookie_email_association (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-terms-popup-on-user-login-wootagger.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-terms-popup-on-user-login-wootagger.php
+++ b/includes/class-terms-popup-on-user-login-wootagger.php
@@ -24 +24 @@
+                // FIX: esc_html( $tpul_visitor_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($tpul_visitor_id) . '</p>';
```

---

```
======================================
Round Summary

Target:          terms-popup-on-user-login
Version:         2.1.2
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      error_log('TPUL_Terms_Userstate_Service::old_record: ' . print_r($old_user_state
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
