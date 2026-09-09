# Vulnerability Scan Report — `wp-user-manager` v2.9.18

- Generated: 2026-09-09 22:40:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f1cc6192f1d2be51faa8d6f93f6a98ec4b8ecde17dc6638ac9b27010f58fccc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 1 |
| 🧭 sweep_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `vendor-dist/wp-user-manager/wp-notices/wp-notices.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
+++ b/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
@@ -177 +177 @@
+        // FIX: esc_html( $instance )   /* or esc_attr / wp_kses_post depending on context */
         echo self::$instance->dismiss_notice($id);
```

### 🟡 SSRF — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -532 +532 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -539 +539 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `vendor-dist/symfony/translation/Resources/bin/translation-status.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-dist/symfony/translation/Resources/bin/translation-status.php
+++ b/vendor-dist/symfony/translation/Resources/bin/translation-status.php
@@ -49 +49 @@
+// FIX: esc_html( $argv[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo \str_replace('translation-status.php', $argv[0], $usageInstructions);
```

### 🔵 XSS — `vendor-dist/wp-user-manager/wp-notices/wp-notices.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
+++ b/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
@@ -105 +105 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             \printf('<div id="%3$s" class="%1$s"><p>%2$s</p></div>', \trim(\implode(' ', $class)), $notice['content'], "tdp-{$id}");
```

### ⚪ OPTIONS_WRITE — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:611` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -611 +611 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $cache_key, $data, 'no' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integrations/stripe/Registration.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpum_stripe_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_register() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/install.php:218` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpum_version_upgraded_from, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/integrations/stripe/Controllers/Products.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpum_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/functions.php:393` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in wpum_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/functions.php:394` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in wpum_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `vendor-dist/wp-user-manager/wp-optionskit/includes/class-wpok-rest-server.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_options is [ANY-LOGGED-IN? | CRITICAL] with guard=wpok_verifynonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `vendor-dist/htmlburger/carbon-fields/core/Libraries/Sidebar_Manager/Sidebar_Manager.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler action_handler is [NO-GUARD | HIGH] with guard=wp_ajax_carbon_fields_add_sidebar,wp_ajax_carbon_fields_remove_sidebar and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `vendor-dist/wp-user-manager/wp-notices/wp-notices.php:166` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_tdp_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_wpum_stripe_register -> handle_register`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_wpum_stripe_register reaches handle_register() with NO authorization guard, and that path touches submit_handler() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -553 +553 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			delete_option( md5( 'edd_plugin_' . sanitize_key( $_REQUEST['plugin'] ) . '_' . $this->beta . '_version_info' ) );
```

---

```
======================================
Round Summary

Target:          wp-user-manager
Version:         2.9.18
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      echo self::$instance->dismiss_notice($id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
