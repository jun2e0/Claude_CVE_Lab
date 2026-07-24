# Vulnerability Scan Report — `cleantalk-spam-protect` v6.84

- Generated: 2026-07-24 14:16:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `135c9f1a2393f03f1e0d348a0815fd720cf54d0ec76b4da5dc02503e66acd8fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 33 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/Cleantalk/ApbctWP/FindSpam/UsersChecker.php:558` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/FindSpam/UsersChecker.php
+++ b/lib/Cleantalk/ApbctWP/FindSpam/UsersChecker.php
@@ -558 +558 @@
+            // FIX: esc_html( $_POST['filename'] )   /* or esc_attr / wp_kses_post depending on context */
             echo 'Export error.'; // file not exists or empty $_POST['filename']
```

### ⚪ HEADER_INJECTION — `lib/Cleantalk/ApbctWP/Variables/Cookie.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/Variables/Cookie.php
+++ b/lib/Cleantalk/ApbctWP/Variables/Cookie.php
@@ -188 +188 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             setcookie($name, $value, $params);
```

### ⚪ HEADER_INJECTION — `lib/Cleantalk/ApbctWP/Variables/Cookie.php:191` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/Variables/Cookie.php
+++ b/lib/Cleantalk/ApbctWP/Variables/Cookie.php
@@ -191 +191 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             setcookie($name, $value, $expires, $path, $domain, $secure, $httponly);
```

### ⚪ HEADER_INJECTION — `lib/Cleantalk/Variables/Cookie.php:92` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/Variables/Cookie.php
+++ b/lib/Cleantalk/Variables/Cookie.php
@@ -92 +92 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             setcookie($name, $value, $params);
```

### ⚪ HEADER_INJECTION — `lib/Cleantalk/Variables/Cookie.php:95` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/Variables/Cookie.php
+++ b/lib/Cleantalk/Variables/Cookie.php
@@ -95 +95 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             setcookie($name, $value, $expires, $path, $domain, $secure, $httponly);
```

### 🟣 BROKEN_ACCESS_CONTROL — `cleantalk.php:755` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ct_feedback_user`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler apbct_user__send_feedback() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpuf_submit_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mymail_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wysija_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cs_registration_validation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:send_message`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:request_appointment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:zn_do_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:vfb_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:frm_entries_create`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:td_mod_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tmpl_ajax_check_user_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tevolution_submit_from_preview`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:submit_form_recaptcha_validation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smuzform-storage`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rwp_ajax_action_rating`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uwp_ajax_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpuf_submit_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mymail_form_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wysija_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cs_registration_validation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:send_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:request_appointment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zn_do_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vfb_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:frm_entries_create`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:td_mod_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tmpl_ajax_check_user_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:90` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tevolution_submit_from_preview`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/cleantalk-ajax.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tmpl_submit_form_recaptcha_validation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/Cleantalk/ApbctWP/AdminNotices.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cleantalk_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax setNoticeDismissed() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/Cleantalk/Antispam/IntegrationsByClass/Woocommerce.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woocommerce_checkout`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ct_ajax_hook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/Cleantalk/Antispam/IntegrationsByClass/Woocommerce.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woocommerce_checkout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ct_ajax_hook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `lib/Cleantalk/Antispam/Integrations/Amelia.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/Antispam/Integrations/Amelia.php
+++ b/lib/Cleantalk/Antispam/Integrations/Amelia.php
@@ -19 +19 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents('php://input');
```

### ⚫ XSS — `inc/cleantalk-public-integrations.php:1687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cleantalk-public-integrations.php
+++ b/inc/cleantalk-public-integrations.php
@@ -1687 +1687 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_json_encode($data);
```

### ⚫ XSS — `lib/Cleantalk/ApbctWP/CleantalkListTable.php:364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/CleantalkListTable.php
+++ b/lib/Cleantalk/ApbctWP/CleantalkListTable.php
@@ -364 +364 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `lib/Cleantalk/ApbctWP/CleantalkListTable.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/CleantalkListTable.php
+++ b/lib/Cleantalk/ApbctWP/CleantalkListTable.php
@@ -367 +367 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `lib/Cleantalk/ApbctWP/CleantalkListTable.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/CleantalkListTable.php
+++ b/lib/Cleantalk/ApbctWP/CleantalkListTable.php
@@ -370 +370 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `lib/Cleantalk/ApbctWP/CleantalkListTable.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/Cleantalk/ApbctWP/CleantalkListTable.php
+++ b/lib/Cleantalk/ApbctWP/CleantalkListTable.php
@@ -373 +373 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          cleantalk-spam-protect
Version:         6.84
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      38  FalsePositives(x-verified): 6
Root Cause:      echo 'Export error.'; // file not exists or empty $_POST['filename']
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
