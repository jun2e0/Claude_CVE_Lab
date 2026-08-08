# Vulnerability Scan Report — `botblocker-security` v1.7.3

- Generated: 2026-08-08 05:49:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c91df2f0f78242ceaca2bf1cb1a262aaaec583b7ca29f74e41cb5c23f2a41e87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 12 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/botblocker/traits/class-botblocker-cookie-trait.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-cookie-trait.php
+++ b/includes/botblocker/traits/class-botblocker-cookie-trait.php
@@ -165 +165 @@
+		// FIX: use an allowlist; validate_file($_SERVER['HTTP_X_FORWARDED_PROTO']) and restrict to a known base dir
 		if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && strtolower( trim( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) === 'https' ) {    // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- HTTP_X_FORWARDED_PROTO is not user input and does not require nonce verification. It is used for detecting secure connections when behind certain types of proxies.
```

### 🟠 LFI — `includes/botblocker/traits/class-botblocker-cookie-trait.php:168` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-cookie-trait.php
+++ b/includes/botblocker/traits/class-botblocker-cookie-trait.php
@@ -168 +168 @@
+		// FIX: use an allowlist; validate_file($_SERVER['HTTP_X_FORWARDED_SSL']) and restrict to a known base dir
 		if ( isset( $_SERVER['HTTP_X_FORWARDED_SSL'] ) && strtolower( trim( $_SERVER['HTTP_X_FORWARDED_SSL'] ) ) === 'on' ) {   // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- HTTP_X_FORWARDED_SSL is not user input and does not require nonce verification. It is used for detecting secure connections when behind certain types of proxies.
```

### 🟠 LFI — `includes/botblocker/traits/class-botblocker-payment-trait.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-payment-trait.php
+++ b/includes/botblocker/traits/class-botblocker-payment-trait.php
@@ -58 +58 @@
+			// FIX: use an allowlist; validate_file($uri) and restrict to a known base dir
 			$uri = (string) wp_unslash( $_SERVER['REQUEST_URI'] );  // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- REQUEST_URI is not user input and does not require nonce verification. It is used for matching against known payment gateway callback patterns.
```

### 🟠 LFI — `includes/botblocker/traits/class-botblocker-payment-trait.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-payment-trait.php
+++ b/includes/botblocker/traits/class-botblocker-payment-trait.php
@@ -140 +140 @@
+		// FIX: use an allowlist; validate_file($params) and restrict to a known base dir
 		if ( empty( $params ) && ! empty( $_GET ) ) {   // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- $_GET is used for matching against known payment gateway callback patterns and does not require nonce verification.
```

### 🟠 LFI — `includes/botblocker/traits/class-botblocker-payment-trait.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-payment-trait.php
+++ b/includes/botblocker/traits/class-botblocker-payment-trait.php
@@ -166 +166 @@
+		// FIX: use an allowlist; validate_file($_REQUEST['action']) and restrict to a known base dir
 		if ( ! empty( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- 'action' parameter is used for matching against known payment gateway callback patterns and does not require nonce verification.
```

### 🟡 LFI — `includes/ajax/class-botblocker-ajax-backup.php:216` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/class-botblocker-ajax-backup.php
+++ b/includes/ajax/class-botblocker-ajax-backup.php
@@ -216 +216 @@
+// FIX: use an allowlist; validate_file($sent) and restrict to a known base dir
 $sent = readfile( $zip_file );    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟡 LFI — `includes/ajax/class-botblocker-ajax-debug.php:236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/class-botblocker-ajax-debug.php
+++ b/includes/ajax/class-botblocker-ajax-debug.php
@@ -236 +236 @@
+// FIX: use an allowlist; validate_file($sent) and restrict to a known base dir
 $sent = readfile( $log_path );    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟡 LFI — `includes/botblocker/traits/class-botblocker-response-trait.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-response-trait.php
+++ b/includes/botblocker/traits/class-botblocker-response-trait.php
@@ -49 +49 @@
+// FIX: use an allowlist; validate_file($imagePath) and restrict to a known base dir
 readfile( $imagePath );
```

### 🟡 LFI — `includes/hook/class-botblocker-addon-hooks.php:464` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hook/class-botblocker-addon-hooks.php
+++ b/includes/hook/class-botblocker-addon-hooks.php
@@ -464 +464 @@
+// FIX: use an allowlist; validate_file($old_addon['core']) and restrict to a known base dir
 include_once $old_addon['core'];
```

### 🟡 LFI — `includes/hook/class-botblocker-addon-hooks.php:513` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hook/class-botblocker-addon-hooks.php
+++ b/includes/hook/class-botblocker-addon-hooks.php
@@ -513 +513 @@
+// FIX: use an allowlist; validate_file($updated_addons[ $slug ]) and restrict to a known base dir
 include_once $updated_addons[ $slug ]['core'];
```

### 🟢 RCE — `includes/class-botblocker-addons.php:684` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $post)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-botblocker-addons.php
+++ b/includes/class-botblocker-addons.php
@@ -684 +684 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $clean ) + allowlist
 $clean    = is_callable( $sanitize ) ? call_user_func( $sanitize, $raw ) : self::sanitizeSettingsValue( $raw );
```

### 🟢 OPTIONS_WRITE — `includes/class-botblocker-addons.php:685` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $post)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-botblocker-addons.php
+++ b/includes/class-botblocker-addons.php
@@ -685 +685 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option, $clean );
```

### 🟣 BROKEN_ACCESS_CONTROL — `botblocker-security.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bbcs_botblocker_check`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler bbcs_botblocker_ajax_check() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['botblocker_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/utilites/2FA/inc-botblocker-2fa.php:336` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bbcs_2fa_setup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax bbcs_handle_2fa_setup_ajax() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/utilites/2FA/inc-botblocker-2fa.php:407` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bbcs_reset_2fa`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax bbcs_ajax_reset_2fa() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/botblocker/traits/class-botblocker-visitor-trait.php:1086` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bbcs_sessions, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-botblocker-addons.php:685` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install/class-botblocker-migration.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bbcs_db_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install/migrations/migration-2-7-0.php:145` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install/migrations/migration-2-7-0.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/utilites/2FA/inc-botblocker-2fa.php:390` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_2fa_secret, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/ajax/class-botblocker-ajax-ip-rules-trait.php:1206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler importList is [PUBLIC | HIGH] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/botblocker/traits/class-botblocker-local-trait.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processLocalRequest is [PUBLIC | HIGH] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/botblocker/traits/class-botblocker-post-trait.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processPostRequest is [PUBLIC | HIGH] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/botblocker/traits/class-botblocker-post-trait.php:479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler process_wrong_click is [PUBLIC | HIGH] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/botblocker/traits/class-botblocker-response-trait.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler select_request_mode is [PUBLIC | HIGH] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/utilites/2FA/inc-botblocker-2fa.php:338` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bbcs_handle_2fa_setup_ajax is [PUBLIC | HIGH+SENSITIVE] with guard=botblocker_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/botblocker/traits/class-botblocker-post-trait.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-post-trait.php
+++ b/includes/botblocker/traits/class-botblocker-post-trait.php
@@ -222 +222 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', $args );
```

### ⚫ LFI — `includes/botblocker/traits/class-botblocker-payment-trait.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/botblocker/traits/class-botblocker-payment-trait.php
+++ b/includes/botblocker/traits/class-botblocker-payment-trait.php
@@ -167 +167 @@
+			// FIX: use an allowlist; validate_file($action) and restrict to a known base dir
 			$action = strtolower( sanitize_text_field( wp_unslash( (string) $_REQUEST['action'] ) ) );  // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- 'action' parameter is used for matching against known payment gateway callback patterns and does not require nonce verification.
```

---

```
======================================
Round Summary

Target:          botblocker-security
Version:         1.7.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 2
Root Cause:      if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && strtolower( trim( $_SERVER['
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
