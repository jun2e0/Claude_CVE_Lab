# Vulnerability Scan Report — `wpstream` v4.13.2

- Generated: 2026-09-03 22:26:27Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c89afd87e641997dd4b8901269a385f9a226c60e1b42f2a5f4228ac9d9a644a9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| 🟣 authz_review | 14 |
| 🧭 sweep_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 14 |
| ⚫ likely_false_positive | 11 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 AUTH_BYPASS — `includes/class-wpstream-live-api-connection.php:1478` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [second-order stored->read]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/includes/class-wpstream-live-api-connection.php
+++ b/includes/class-wpstream-live-api-connection.php
@@ -1478 +1478 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 if ( $username=='' || $password==''){
```

### 🔵 XSS — `admin/class-wpstream-admin.php:2088` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -2088 +2088 @@
+                                                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                                                         print '>'.$value.'</option>';
```

### 🔵 XSS — `admin/class-wpstream-admin.php:3314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -3314 +3314 @@
+                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                         print '>'.$value.'</option>';
```

### 🔵 OPTIONS_WRITE — `admin/class-wpstream-admin.php:5055` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -5055 +5055 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('wpstream_api_password',$password);
```

### 🔵 OPTIONS_WRITE — `admin/class-wpstream-admin.php:5215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -5215 +5215 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option('wpstream_api_password',$wpstream_register_password);
```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/ajax-functions.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_handle_watch_later_item_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax wpstream_handle_watch_later_item_ajax() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:handle_forgot_pass`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_forgot_pass() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['login_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_login() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_register() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_forgot_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_forgot_pass() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_dashboard_save_channel_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_dashboard_save_channel_data() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_dashboard_save_user_address`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_dashboard_save_user_address() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_delete_profile_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_delete_profile_attachment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_remove_post_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_remove_post_id_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_update_default_channel_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_update_default_channel_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_update_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_check_event_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_check_event_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-player.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpstream_player_check_status`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpstream_player_check_status() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-player.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_player_check_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpstream_player_check_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/class-wpstream-admin.php:817` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,SHORTCODE, key=webcaster_url)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wpstream-public.php:2102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=hlsDecryptionKey)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-wpstream-public.php:2192` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=hlsDecryptionKey)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-wpstream-live-api-connection.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in wpstream_admin_notices - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/ajax-functions.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpstream_handle_watch_later_item_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_wpstream_handle_watch_later_item_ajax and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `integrations/buddyboss/buddyboss.php:424` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpstream_buddy_boss_select_channel_function is [NO-GUARD | HIGH] with guard=wp_ajax_wpstream_buddy_boss_select_channel_function and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_handle_register -> handle_register`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_handle_register reaches handle_register() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-wpstream-player.php:82` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_wpstream_player_check_status -> wpstream_player_check_status`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_wpstream_player_check_status reaches wpstream_player_check_status() with NO authorization guard, and that path touches wpstream_check_event_status_api_call() -> wpstream_get_token() -> wpstream_club_get_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\class-wpstream-player.php:82` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_wpstream_player_check_status -> wpstream_player_check_status`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_nopriv_wpstream_player_check_status reaches wpstream_player_check_status() with NO authorization guard, and that path touches wpstream_check_event_status_api_call() -> wpstream_get_token() -> wpstream_club_get_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `admin/class-wpstream-admin.php:1715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1715 +1715 @@
+                            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                             update_option( sanitize_key('wpstream_'.$variable), sanitize_text_field ($value) );
```

### ⚫ OPTIONS_WRITE — `admin/class-wpstream-admin.php:1720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1720 +1720 @@
+                           // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                            update_option( sanitize_key('wpstream_stream_role'), $value );
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1992` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1992 +1992 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=general_options"       class="nav-tab '; echo $active_tab == 'general_options' ? 'nav-tab-active' : '';     echo '">'.esc_html__('General Options','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1993` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1993 +1993 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=default_options"       class="nav-tab '; echo $active_tab == 'default_options' ? 'nav-tab-active' : '';     echo '">'.esc_html__('Default Channel Settings','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1994` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1994 +1994 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=default_options_vod"   class="nav-tab '; echo $active_tab == 'default_options_vod' ? 'nav-tab-active' : ''; echo '">'.esc_html__('VOD Settings','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1995` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1995 +1995 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=subscription_options"  class="nav-tab '; echo $active_tab == 'subscription_options' ? 'nav-tab-active' : '';echo '">'.esc_html__('Subscription Options','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1996` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1996 +1996 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=messages_options"      class="nav-tab '; echo $active_tab == 'messages_options' ? 'nav-tab-active' : '';    echo '">'.esc_html__('Customize Messages','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1997` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1997 +1997 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=support_tab"           class="nav-tab '; echo $active_tab == 'support_tab' ? 'nav-tab-active' : '';         echo '">'.esc_html__('Support','wpstream').'</a>
```

### ⚫ OPTIONS_WRITE — `admin/class-wpstream-admin.php:2649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -2649 +2649 @@
+                                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                                     update_option( sanitize_key('wpstream_api_username'), sanitize_text_field($value) );
```

### ⚫ OPTIONS_WRITE — `admin/class-wpstream-admin.php:2653` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -2653 +2653 @@
+                                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                                     update_option( sanitize_key('wpstream_api_password'), $value );
```

### ⚫ XSS — `admin/class-wpstream-admin.php:800` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,SHORTCODE, key=obs_uri)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpstream
Version:         4.13.2
Finding:         auth_bypass via loose_secret_compare
Status:          likely_true_positive_dataflow
Candidates:      28  FalsePositives(x-verified): 11
Root Cause:      if ( $username=='' || $password==''){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
