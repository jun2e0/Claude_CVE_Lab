# Vulnerability Scan Report — `mycred-toolkit` v1.4.6

- Generated: 2026-07-18 07:14:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57040f279103b286dfd3998720037ef9f6a52d9f94b90cb340517a308a3d7ae7`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/addons/mycred-square/gateways/mycred-square.php:233` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-square/gateways/mycred-square.php
+++ b/includes/addons/mycred-square/gateways/mycred-square.php
@@ -233 +233 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = json_decode(wp_remote_retrieve_body(wp_remote_post($url, array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-gamipress-importer/mycred-gamipress-importer.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mycred_gi_import_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler mycred_gi_import_data() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-gamipress-importer/mycred-gamipress-importer.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred_gi_import_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mycred_gi_import_data() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-github/admin/class-mycred-github-admin.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mg_refresh_repositories_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mg_update_user_repositories() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-github/admin/class-mycred-github-admin.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mg_disconnect_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mg_disconnect_action() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-badgr/includes/shortcodes/mycred-badgr-login.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mycred-badgr-save-logins`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler mycred_badgr_save_logins() writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-badgr/includes/shortcodes/mycred-badgr-login.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mycred-badgr-user-sync`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler mycred_badgr_user_sync() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-badgr/includes/shortcodes/mycred-badgr-login.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-badgr-save-logins`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mycred_badgr_save_logins() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/addons/mycred-badgr/includes/shortcodes/mycred-badgr-login.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mycred-badgr-user-sync`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax mycred_badgr_user_sync() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/addons/mycred-credly/includes/mycred-credly-badge.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-credly/includes/mycred-credly-badge.php
+++ b/includes/addons/mycred-credly/includes/mycred-credly-badge.php
@@ -314 +314 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 						wp_redirect( esc_url( add_query_arg( array(), $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/addons/mycred-credly/includes/mycred-credly-badge.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-credly/includes/mycred-credly-badge.php
+++ b/includes/addons/mycred-credly/includes/mycred-credly-badge.php
@@ -334 +334 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 					wp_redirect( esc_url( add_query_arg( array(), $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ XSS — `includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
+++ b/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
@@ -606 +606 @@
+// FIX: esc_html( $_REQUEST['transaction_total_amount'] )   /* or esc_attr / wp_kses_post depending on context */
 echo esc_attr($_REQUEST['transaction_total_amount']);}
```

### ⚫ XSS — `includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php:619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
+++ b/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
@@ -619 +619 @@
+// FIX: esc_html( $_REQUEST['transaction_note'] )   /* or esc_attr / wp_kses_post depending on context */
 echo esc_attr($_REQUEST['transaction_note']);}
```

### ⚫ XSS — `includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
+++ b/includes/addons/mycred-for-events-manager-pro/gateway.mycred-checkout.php
@@ -628 +628 @@
+						// FIX: esc_html( $_REQUEST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo ( !empty(esc_attr( $_REQUEST['redirect_to'] ) ) ) ? esc_attr( $_REQUEST['redirect_to'] ) : esc_attr( em_wp_get_referer() ); ?>" />
```

---

```
======================================
Round Summary

Target:          mycred-toolkit
Version:         1.4.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 5
Root Cause:      $result = json_decode(wp_remote_retrieve_body(wp_remote_post($url, array(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
