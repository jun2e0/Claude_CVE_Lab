# Vulnerability Scan Report — `sticky-chat-widget` v1.4.2

- Generated: 2026-08-03 05:03:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d8f8af64b1fdf7cb9547654e142b5b6836ad4493d96b347e605937b3e69f566`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 9 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/templates/admin-mail-integration.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/templates/admin-mail-integration.php
+++ b/admin/templates/admin-mail-integration.php
@@ -33 +33 @@
+// FIX: esc_html( $_GET['is_mailchimp_connect'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="scw-mail-integration <?php echo ((isset($_GET['is_mailchimp_connect']) && $_GET['is_mailchimp_connect'] == 1) || (isset($_GET['is_mailpoet_connect']) && $_GET['is_mailpoet_connect'] == 1) || (isset($_GET['is_captcha_connect']) && $_GET['is_captcha_connect'] == 1)) ? "" : "active" ?>">
```

### 🔵 XSS — `admin/templates/admin-mail-integration.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/templates/admin-mail-integration.php
+++ b/admin/templates/admin-mail-integration.php
@@ -91 +91 @@
+// FIX: esc_html( $_GET['is_mailchimp_connect'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="scw-mailchimp-setting <?php echo (isset($_GET['is_mailchimp_connect']) && $_GET['is_mailchimp_connect'] == 1) ? "active" : "" ?>">
```

### 🔵 XSS — `admin/templates/admin-mail-integration.php:154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/templates/admin-mail-integration.php
+++ b/admin/templates/admin-mail-integration.php
@@ -154 +154 @@
+// FIX: esc_html( $_GET['is_mailpoet_connect'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="scw-mailpoet-setting <?php echo (isset($_GET['is_mailpoet_connect']) && $_GET['is_mailpoet_connect'] == 1) ? "active" : "" ?>">
```

### 🔵 XSS — `admin/templates/admin-mail-integration.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/templates/admin-mail-integration.php
+++ b/admin/templates/admin-mail-integration.php
@@ -226 +226 @@
+// FIX: esc_html( $_GET['is_captcha_connect'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="scw-gcaptcha-setting <?php echo (isset($_GET['is_captcha_connect']) && $_GET['is_captcha_connect'] == 1) ? "active" : "" ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_gsb_buttons_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_gsb_buttons_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_change_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gsb_buttons_change_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_remove_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gsb_buttons_remove_widget() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_create_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gsb_buttons_create_widget() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_rename_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gsb_buttons_rename_widget() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_remove_leads`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_leads() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gsb_buttons_remove_single_lead`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_single_lead() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/front-end.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:scw_save_form_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_form_data() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['form_data_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/front-end.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:scw_save_form_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_form_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sticky-chat-widget
Version:         1.4.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      <div class="scw-mail-integration <?php echo ((isset($_GET['is_mailchimp_connect'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
