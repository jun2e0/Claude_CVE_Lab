# Vulnerability Scan Report — `farazsms` v2.7.3

- Generated: 2026-08-18 00:33:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42f94d35a0c3d28bf5d21755c16586c319165b56b3fd13c24efafd7b2b5b2ca8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `modules/aff/class-farazsms-aff.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/aff/class-farazsms-aff.php
+++ b/modules/aff/class-farazsms-aff.php
@@ -432 +432 @@
+// FIX: esc_html( $fields )   /* or esc_attr / wp_kses_post depending on context */
 echo $fields;
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/newsletter/class-farazsms-newsletter.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fsms_newsletter_send_verification_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler fsms_newsletter_send_verification_code() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/woocommerce/class-farazsms-woocommerce.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fsms_send_tracking_code_sms`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler send_tracking_code_sms() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/woocommerce/class-farazsms-woocommerce.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fsms_send_otp_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler fsms_send_otp_code() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/woocommerce/class-farazsms-woocommerce.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fsms_send_tracking_code_sms`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax send_tracking_code_sms() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `modules/woocommerce/class-farazsms-woocommerce.php:262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler send_tracking_code_sms is [NO-GUARD | HIGH] with guard=wp_ajax_fsms_send_tracking_code_sms,wp_ajax_nopriv_fsms_send_tracking_code_sms and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `modules/woocommerce/class-farazsms-woocommerce.php:559` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler fsms_send_otp_code is [NO-GUARD | HIGH] with guard=wp_ajax_fsms_send_otp_code,wp_ajax_nopriv_fsms_send_otp_code and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          farazsms
Version:         2.7.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo $fields;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
