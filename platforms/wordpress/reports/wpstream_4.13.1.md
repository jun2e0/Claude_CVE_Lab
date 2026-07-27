# Vulnerability Scan Report — `wpstream` v4.13.1

- Generated: 2026-07-27 05:18:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf6f23a510137ec2915029330e14cb07f76083e86fbe1f4686379d8c63f8b567`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 14 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/class-wpstream-admin.php:1759` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1759 +1759 @@
+                                                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                                                         print '>'.$value.'</option>';
```

### 🔵 XSS — `admin/class-wpstream-admin.php:2797` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -2797 +2797 @@
+                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                         print '>'.$value.'</option>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/ajax-functions.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_handle_watch_later_item_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax wpstream_handle_watch_later_item_ajax() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:handle_forgot_pass`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_forgot_pass() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['login_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_login() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax handle_register() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `hello-wpstream/framework/classes/class-wpstream-login-register.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_forgot_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_forgot_pass() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_dashboard_save_channel_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_dashboard_save_channel_data() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_dashboard_save_user_address`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_dashboard_save_user_address() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_delete_profile_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_delete_profile_attachment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_remove_post_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_remove_post_id_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_update_default_channel_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_update_default_channel_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_update_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-live-api-connection.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_check_event_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpstream_check_event_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-player.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpstream_player_check_status`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpstream_player_check_status() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpstream-player.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpstream_player_check_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpstream_player_check_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-wpstream-admin.php:1675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1675 +1675 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=general_options"       class="nav-tab '; echo $active_tab == 'general_options' ? 'nav-tab-active' : '';     echo '">'.esc_html__('General Options','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1676 +1676 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=default_options"       class="nav-tab '; echo $active_tab == 'default_options' ? 'nav-tab-active' : '';     echo '">'.esc_html__('Default Channel Settings','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1677` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1677 +1677 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=default_options_vod"   class="nav-tab '; echo $active_tab == 'default_options_vod' ? 'nav-tab-active' : ''; echo '">'.esc_html__('VOD Settings','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1678 +1678 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=subscription_options"  class="nav-tab '; echo $active_tab == 'subscription_options' ? 'nav-tab-active' : '';echo '">'.esc_html__('Subscription Options','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1679 +1679 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=messages_options"      class="nav-tab '; echo $active_tab == 'messages_options' ? 'nav-tab-active' : '';    echo '">'.esc_html__('Customize Messages','wpstream').'</a>
```

### ⚫ XSS — `admin/class-wpstream-admin.php:1680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpstream-admin.php
+++ b/admin/class-wpstream-admin.php
@@ -1680 +1680 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=wpstream_settings&tab=support_tab"           class="nav-tab '; echo $active_tab == 'support_tab' ? 'nav-tab-active' : '';         echo '">'.esc_html__('Support','wpstream').'</a>
```

---

```
======================================
Round Summary

Target:          wpstream
Version:         4.13.1
Finding:         xss via print
Status:          inconclusive_authgated
Candidates:      16  FalsePositives(x-verified): 6
Root Cause:      print '>'.$value.'</option>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
