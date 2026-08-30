# Vulnerability Scan Report — `apppresser` v4.5.3

- Generated: 2026-08-30 23:34:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `737b7471f9be7b24ca31ce6e7b0533340e32d9a2d89e5b9ff9061ff9729e7cf8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🧭 sweep_review | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `apppresser.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_current_user with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/apppresser.php
+++ b/apppresser.php
@@ -194 +194 @@
+					// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 					wp_set_current_user( $userId );
```

### 🟠 AUTH_BYPASS — `apppresser.php:195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_auth_cookie with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_auth_cookie

**Suggested fix (diff):**

```diff
--- a/apppresser.php
+++ b/apppresser.php
@@ -195 +195 @@
+					// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 					wp_set_auth_cookie( $userId, true, false );
```

### 🟠 HEADER_INJECTION — `apppresser.php:473` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/apppresser.php
+++ b/apppresser.php
@@ -473 +473 @@
+		// FIX: strip CR/LF and sanitize before header( $ver )
 		setcookie( 'AppPresser_Appp' . $ver, 'true', time() + ( DAY_IN_SECONDS * 30 ), '/', $domain, 1 );
```

### 🟠 XSS — `inc/AppPresser_SystemInfo.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_SystemInfo.php
+++ b/inc/AppPresser_SystemInfo.php
@@ -35 +35 @@
+		// FIX: esc_html( $_POST['appp-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_strip_all_tags( $_POST['appp-sysinfo'] );
```

### 🟠 HEADER_INJECTION — `inc/AppPresser_Theme_Switcher.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Theme_Switcher.php
+++ b/inc/AppPresser_Theme_Switcher.php
@@ -129 +129 @@
+			// FIX: strip CR/LF and sanitize before header( $domain )
 			setcookie( 'AppPresser_Appp3', '', time() - 300, '/', $domain, 1 );
```

### 🟡 SSRF — `inc/EDD_SL_Plugin_Updater.php:444` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/EDD_SL_Plugin_Updater.php
+++ b/inc/EDD_SL_Plugin_Updater.php
@@ -444 +444 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post(
```

### 🟡 DESERIALIZE — `inc/EDD_SL_Plugin_Updater.php:458` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/EDD_SL_Plugin_Updater.php
+++ b/inc/EDD_SL_Plugin_Updater.php
@@ -458 +458 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `inc/EDD_SL_Plugin_Updater.php:474` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/EDD_SL_Plugin_Updater.php
+++ b/inc/EDD_SL_Plugin_Updater.php
@@ -474 +474 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟢 XSS — `inc/AppPresser_Admin_Settings.php:465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Admin_Settings.php
+++ b/inc/AppPresser_Admin_Settings.php
@@ -465 +465 @@
+// FIX: esc_html( $current_class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a class="nav-tab' . $current_class . '" data-selector="tab-' . $tab . '" href="?page=' . self::$page_slug . '&tab=tab-' . $tab . '">' . $name . '</a>';
```

### 🟢 XSS — `inc/AppPresser_Admin_Settings.php:478` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Admin_Settings.php
+++ b/inc/AppPresser_Admin_Settings.php
@@ -478 +478 @@
+// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 echo '<table class="appp-tabs form-table tab-' . $tab . $current_class . '">';
```

### 🟢 XSS — `inc/AppPresser_Admin_Settings.php:503` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Admin_Settings.php
+++ b/inc/AppPresser_Admin_Settings.php
@@ -503 +503 @@
+// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="appp-tabs tab-' . $tab . $current_class . '">';
```

### 🟢 OPTIONS_WRITE — `inc/AppPresser_Logger.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_status)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Logger.php
+++ b/inc/AppPresser_Logger.php
@@ -121 +121 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::$logging_status_option, $new_status );
```

### 🟢 AUTH_BYPASS — `inc/AppPresser_Theme_Switcher.php:158` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_auth_cookie

**Suggested fix (diff):**

```diff
--- a/inc/AppPresser_Theme_Switcher.php
+++ b/inc/AppPresser_Theme_Switcher.php
@@ -158 +158 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_auth_cookie( $decrypted_id, true );
```

### ⚪ OPTIONS_WRITE — `inc/EDD_SL_Plugin_Updater.php:506` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/EDD_SL_Plugin_Updater.php
+++ b/inc/EDD_SL_Plugin_Updater.php
@@ -506 +506 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $cache_key, $data );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/AppPresser_Logger.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:log_dismiss`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler log_dismiss() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `apppresser.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from REST-PARAM in login_user_from_iframe - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `apppresser.php:195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from REST-PARAM in login_user_from_iframe - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/AppPresser_Theme_Switcher.php:158` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from UNSLASHED-REQUEST in maybe_set_cookies - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `inc\AppPresser_WPAPI_Mods.php:434` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST appp/v1 /register -> register_user`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST appp/v1 /register reaches register_user() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `inc\AppPresser_WPAPI_Mods.php:725` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST appp/v1 /reset-password -> reset_password`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST appp/v1 /reset-password reaches reset_password() with NO authorization guard, and that path touches validate_reset_password() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          apppresser
Version:         4.5.3
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 0
Root Cause:      wp_set_current_user( $userId );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
