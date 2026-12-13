# Vulnerability Scan Report — `rapidchat` v1.0.1

- Generated: 2026-12-12 11:38:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `36fd89644b6318d378a15fc6a23e172fe415d5023f03b9bb58b1977b0e41d5e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 7 |
| 🔵 inconclusive_authgated | 18 |
| 🟣 authz_review | 7 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `main/ajax-guest.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax-guest.php
+++ b/main/ajax-guest.php
@@ -205 +205 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		'file'  => isset($_FILES['file']) ? $_FILES['file'] : array(), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- an upload array; rapidchat_attachment_upload() validates it with wp_handle_upload() and an allowed-type list.
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:733` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -733 +733 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_show_home_tab', isset($_POST['rapidchat_show_home_tab']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:736` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -736 +736 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_brand_title', rapidchat_encode_emoji_option(sanitize_text_field(wp_unslash($_POST['rapidchat_brand_title']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:739` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -739 +739 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_greeting_title', rapidchat_encode_emoji_option(sanitize_text_field(wp_unslash($_POST['rapidchat_greeting_title']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:742` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -742 +742 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_greeting_desc', rapidchat_encode_emoji_option(sanitize_textarea_field(wp_unslash($_POST['rapidchat_greeting_desc']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:745` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -745 +745 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_home_action_title', rapidchat_encode_emoji_option(sanitize_text_field(wp_unslash($_POST['rapidchat_home_action_title']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:748` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -748 +748 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_home_action_sub', rapidchat_encode_emoji_option(sanitize_text_field(wp_unslash($_POST['rapidchat_home_action_sub']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:751` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -751 +751 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_offline_message', rapidchat_encode_emoji_option(sanitize_textarea_field(wp_unslash($_POST['rapidchat_offline_message']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:765` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -765 +765 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_auto_display', isset($_POST['rapidchat_auto_display']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:767` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -767 +767 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_wa_button', isset($_POST['rapidchat_wa_button']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:769` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -769 +769 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_wa_button_number', substr(preg_replace('/\D/', '', sanitize_text_field(wp_unslash($_POST['rapidchat_wa_button_number']))), 0, 15));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:772` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -772 +772 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_wa_button_text', rapidchat_encode_emoji_option(mb_substr(sanitize_text_field(wp_unslash($_POST['rapidchat_wa_button_text'])), 0, 200)));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:775` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -775 +775 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_prechat_show_message', isset($_POST['rapidchat_prechat_show_message']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:776` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -776 +776 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_prechat_require_message', isset($_POST['rapidchat_prechat_require_message']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:778` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -778 +778 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_prechat_intro_title', rapidchat_encode_emoji_option(sanitize_text_field(wp_unslash($_POST['rapidchat_prechat_intro_title']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:781` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -781 +781 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('rapidchat_prechat_intro_text', rapidchat_encode_emoji_option(sanitize_textarea_field(wp_unslash($_POST['rapidchat_prechat_intro_text']))));
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:784` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -784 +784 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_geolocate', isset($_POST['rapidchat_geolocate']) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `main/page-settings.php:785` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/page-settings.php
+++ b/main/page-settings.php
@@ -785 +785 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rapidchat_trust_proxy', isset($_POST['rapidchat_trust_proxy']) ? 1 : 0);
```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_authenticate_user`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler rapidchat_authenticate_user() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rapidchat_user_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:121` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_conversation_user`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler rapidchat_conversation_user() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_find_conversation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rapidchat_find_conversation() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:174` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_post_message`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rapidchat_post_message() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:197` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_upload_attachment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rapidchat_upload_attachment() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rapidchat_admin_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:210` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rapidchat_rate_conversation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rapidchat_rate_conversation() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax-operator.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rapidchat_admin_conversations_user`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax rapidchat_admin_conversations_user() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `main/widget.php:221` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND,SHORTCODE, key=rapidchat_show_home_tab)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:249` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler rapidchat_destroy_chat_session is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_rapidchat_destroy_chat_session,wp_ajax_rapidchat_destroy_chat_session and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `main/ajax-guest.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler rapidchat_authenticate_user is [PUBLIC | HIGH] with guard=rapidchat_user_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          rapidchat
Version:         1.0.1
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      28  FalsePositives(x-verified): 0
Root Cause:      'file'  => isset($_FILES['file']) ? $_FILES['file'] : array(), // phpcs:ignore W
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
