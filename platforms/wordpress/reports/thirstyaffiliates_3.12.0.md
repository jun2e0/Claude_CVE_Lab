# Vulnerability Scan Report — `thirstyaffiliates` v3.12.0

- Generated: 2026-07-29 05:44:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `42ed14ebf86c3d4fee4d4a595b963b4c122eb0a329a984fd1309c30985655473`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `vendor-prefixed/caseproof/ground-level-mothership/Api/Request.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/caseproof/ground-level-mothership/Api/Request.php
+++ b/vendor-prefixed/caseproof/ground-level-mothership/Api/Request.php
@@ -112 +112 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Onboarding.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_onboarding_unset_content`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax unset_content() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Onboarding.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_onboarding_finish`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax finish() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Script_Loader.php:554` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Settings.php:2067` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_dismiss_upgrade_header`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_upgrade_header() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Stats_Reporting.php:1114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ta_click_data_redirect`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_save_click_data_on_redirect() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Stripe.php:1558` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_dismiss_customer_portal_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_customer_portal_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Stripe_Connect.php:131` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_stripe_connect_refresh`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_refresh_tokens() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Models/Stripe_Connect.php:132` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ta_stripe_connect_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_disconnect() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `Models/Affiliate_Link_Attachment.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Models/Affiliate_Link_Attachment.php
+++ b/Models/Affiliate_Link_Attachment.php
@@ -166 +166 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ SSRF — `Models/Authenticator.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Models/Authenticator.php
+++ b/Models/Authenticator.php
@@ -212 +212 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(TA_AUTH_SERVICE_URL . "/api/tokens/{$site_uuid}", array(
```

### ⚫ XSS — `Models/Link_Fixer.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Models/Link_Fixer.php
+++ b/Models/Link_Fixer.php
@@ -268 +268 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `Models/Link_Picker.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Models/Link_Picker.php
+++ b/Models/Link_Picker.php
@@ -371 +371 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `Models/Settings.php:1902` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Models/Settings.php
+++ b/Models/Settings.php
@@ -1902 +1902 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ OPEN_REDIRECT — `Models/Authenticator.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Models/Authenticator.php
+++ b/Models/Authenticator.php
@@ -241 +241 @@
+       // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['method_id'], home_url() ) )
        wp_redirect( Stripe_Connect_Helper::get_stripe_connect_url( $_GET['method_id'] ) );
```

### ⚫ XSS — `views/admin/onboarding/license.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/onboarding/license.php
+++ b/views/admin/onboarding/license.php
@@ -51 +51 @@
+      // FIX: esc_html( $_GET['license_error'] )   /* or esc_attr / wp_kses_post depending on context */
       <p><?php echo esc_html(sanitize_text_field(wp_unslash($_GET['license_error']))); ?></p>
```

---

```
======================================
Round Summary

Target:          thirstyaffiliates
Version:         3.12.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 7
Root Cause:      $response = wp_remote_request($url, $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
