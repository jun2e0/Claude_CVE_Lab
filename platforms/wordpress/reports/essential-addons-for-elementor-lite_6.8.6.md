# Vulnerability Scan Report — `essential-addons-for-elementor-lite` v6.8.6

- Generated: 2026-10-15 22:59:09Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7accf8d082b89d0b719f7f09763eac69b0e2e9810ad369403cbe5cda4c006e41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 30 |
| 🧭 sweep_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/Classes/WPDeveloper_Plugin_Installer.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/WPDeveloper_Plugin_Installer.php
+++ b/includes/Classes/WPDeveloper_Plugin_Installer.php
@@ -286 +286 @@
+// FIX: wp_http_validate_url( $remote_urls[ $promotype ] ) + host allowlist before the request
 wp_remote_get( $remote_urls[ $promotype ][ $slug ] );
```

### 🟡 XSS — `includes/Traits/Ajax_Handler.php:366` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Ajax_Handler.php
+++ b/includes/Traits/Ajax_Handler.php
@@ -366 +366 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 XSS — `includes/Traits/Ajax_Handler.php:1380` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Ajax_Handler.php
+++ b/includes/Traits/Ajax_Handler.php
@@ -1380 +1380 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟡 SSRF — `includes/Traits/Facebook_Feed.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Facebook_Feed.php
+++ b/includes/Traits/Facebook_Feed.php
@@ -76 +76 @@
+// FIX: wp_http_validate_url( $facebook_data ) + host allowlist before the request
 $facebook_data = wp_remote_retrieve_body( wp_remote_get( $this->get_url($page_id, $token, $source, $display_comment), [
```

### 🔵 OPTIONS_WRITE — `includes/Traits/Helper.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Helper.php
+++ b/includes/Traits/Helper.php
@@ -57 +57 @@
+				    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				    update_option( 'eael_save_typeform_personal_token', sanitize_text_field( wp_unslash( $_GET[ 'typeform_tk' ] ) ), false );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/Classes/Plugin_Usage_Tracker.php:492` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=siteId, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Classes/Plugin_Usage_Tracker.php:732` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpins_deactivation_reason_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Classes/Plugin_Usage_Tracker.php:736` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpins_deactivation_details_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Classes/WPDeveloper_Notice.php:808` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Elements/Business_Reviews.php:2956` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=cache_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Elements/Business_Reviews.php:2997` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=cache_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Elements/NFT_Gallery.php:3004` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Elements/NFT_Gallery.php:3090` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Theme_Builder/Core/Template_Cache.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Theme_Builder/Core/Template_Cache.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1230` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1250` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1264` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1276` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1293` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1304` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1317` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1383` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_error_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:1396` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=eael_lostpassword_success_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:3136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=eael_phone_number, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Login_Registration.php:3138` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Twitter_Feed.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=eael_twitter_feed_ac_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Twitter_Feed.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=eael_twitter_feed_ac_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Traits/Twitter_Feed.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/Traits/Helper.php:788` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from REST-PARAM in sanitize_taxonomy_data - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `includes/Traits/Facebook_Feed.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in facebook_feed_render_items, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Traits/Login_Registration.php:2669` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in eael_otp_finalize_login - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Traits/Login_Registration.php:2670` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in eael_otp_finalize_login - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Classes/WPDeveloper_Notice.php:822` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upsale_notice_dissmiss is [ANY-LOGGED-IN? | HIGH] with guard=wpdeveloper_upsale_notice_dissmiss and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_eael_lr_verify_otp -> eael_ajax_verify_otp`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_eael_lr_verify_otp reaches eael_ajax_verify_otp() with NO authorization guard, and that path touches eael_otp_finalize_login() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/Traits/Login_Registration.php:2157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Login_Registration.php
+++ b/includes/Traits/Login_Registration.php
@@ -2157 +2157 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = json_decode( wp_remote_retrieve_body( wp_remote_post( $endpoint, [ 'body' => $data ] ) ), 1 );
```

### ⚫ SSRF — `includes/Traits/Login_Registration.php:2187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Login_Registration.php
+++ b/includes/Traits/Login_Registration.php
@@ -2187 +2187 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = json_decode( wp_remote_retrieve_body( wp_remote_post( $endpoint, [ 'body' => $data ] ) ), 1 );
```

### ⚫ XSS — `includes/Elements/Login_Register.php:6909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -6909 +6909 @@
+            // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
             <section id="eael-login-form-wrapper" class="<?php echo esc_attr( trim( $default_hide_class . $otp_active_class ) ); ?>" data-recaptcha-theme="<?php echo esc_attr( $rc_theme ); ?>" data-recaptcha-size="<?php echo esc_attr( $rc_size ); ?>">
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7200 +7200 @@
+                    // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
                     class="<?php echo esc_attr( trim( $default_hide_class . $otp_active_class ) ); ?>"
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7634 +7634 @@
+                    // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
                     class="<?php echo esc_attr( $default_hide_class ); ?>"
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7811 +7811 @@
+            // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
             <section id="eael-resetpassword-form-wrapper" class="<?php echo esc_attr( $default_hide_class ); ?>" >
```

---

```
======================================
Round Summary

Target:          essential-addons-for-elementor-lite
Version:         6.8.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      36  FalsePositives(x-verified): 6
Root Cause:      wp_remote_get( $remote_urls[ $promotype ][ $slug ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
