# Vulnerability Scan Report — `branda-white-labeling` v3.4.31

- Generated: 2026-07-23 13:37:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `44277fd717927b1c961978735732e2c72fa81a44ed8f71ce53bed00312db2c24`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 11 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc/modules/utilities/import.php:249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/modules/utilities/import.php
+++ b/inc/modules/utilities/import.php
@@ -249 +249 @@
+				// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 				include_once $file;
```

### ⚪ RCE — `inc/class-branda-helper.php:343` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-branda-helper.php
+++ b/inc/class-branda-helper.php
@@ -343 +343 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value           = call_user_func( $callback, $callback_params );
```

### ⚪ RCE — `inc/class-branda-helper.php:3746` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-branda-helper.php
+++ b/inc/class-branda-helper.php
@@ -3746 +3746 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $content ) + allowlist
 							$content .= call_user_func( $data['callback'], $widget_id, $value );
```

### ⚪ RCE — `inc/class-branda-helper.php:4994` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-branda-helper.php
+++ b/inc/class-branda-helper.php
@@ -4994 +4994 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitized_payload[ $key ] ) + allowlist
 					$sanitized_payload[ $key ] = call_user_func( $sanitize_methods[ $key ], $value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-branda-admin.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_module_copy_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_copy_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-simple-options.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:simple_option_reset_section`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_section() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/admin/tips.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_admin_panel_tips`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_dissmissed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/front-end/cookie-notice.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ub_cookie_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_user_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/login-screen/login-screen.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_login_screen_set_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_set_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-feeds.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_feed_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-feeds.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_feed_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-feeds.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_feed_delete_bulk`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_bulk() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-widgets.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_widget_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-widgets.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_widget_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/widgets/dashboard-widgets.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:branda_dashboard_widget_visibility_reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_visibility_reset() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/modules/login-screen/signup-password.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/login-screen/signup-password.php
+++ b/inc/modules/login-screen/signup-password.php
@@ -153 +153 @@
+				// FIX: esc_html( $password_2 )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<input type="hidden" name="password_2" value="%s" />', esc_attr( $password_2 ) );
```

---

```
======================================
Round Summary

Target:          branda-white-labeling
Version:         3.4.31
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      include_once $file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
