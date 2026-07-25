# Vulnerability Scan Report — `ninja-gdpr-compliance` v2.7.5

- Generated: 2026-07-25 02:42:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `539dfb9887ac99d4389a9356653e7f2b150aad820593757d071ca3d67fd80bb2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 26 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataAccess.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_dataaccess`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajaxDataAccess() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['njt_gdpr_dataaccess'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataAccess.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_dataaccess_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataAccess.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_dataaccess_request_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxRequestAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataAccess.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_dataaccess`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxDataAccess() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataBreach.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_data_breach_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataRectification.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_data_rectification_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/DataRectification.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_data_rectification_request_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxRequestAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/EuTraffic.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_eu_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ForgetMe.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_forgetme`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajaxForgetMe() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['njt_gdpr_forget_me'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ForgetMe.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_forgetme_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ForgetMe.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_forget_me_request_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxRequestAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ForgetMe.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_forgetme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxForgetMe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/init.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_allow_cookie`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajaxAllowCookie() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/init.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/init.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_allow_cookie`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxAllowCookie() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Integrations.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_save_privacy_settings`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajaxSavePrivacySettings() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Integrations.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_integrations_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Integrations.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_save_privacy_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxSavePrivacySettings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Policy.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_accept_policy`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajaxAcceptPolicy() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['njt_gdpr_policy'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Policy.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_policy_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Policy.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_accept_policy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxAcceptPolicy() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/PrivacySettingsPage.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_pvsettings_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Term.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:njt_gdpr_accept_term`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajaxAcceptTerm() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['njt_gdpr_term'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Term.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_term_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Term.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_accept_term`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxAcceptTerm() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Unsubscribe.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_gdpr_update_unsub_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxUpdateSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Integrations.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Integrations.php
+++ b/src/Integrations.php
@@ -159 +159 @@
+                // FIX: esc_html( $settings['gg'] )   /* or esc_attr / wp_kses_post depending on context */
                 window['ga-disable-<?php echo esc_html($settings['gg']['tracking_id']); ?>'] = true;
```

### ⚫ XSS — `src/Integrations.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Integrations.php
+++ b/src/Integrations.php
@@ -168 +168 @@
+            // FIX: esc_html( $settings['user'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p>'.esc_html($settings['user']['des']).'</p>';
```

### ⚫ XSS — `src/Integrations.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Integrations.php
+++ b/src/Integrations.php
@@ -175 +175 @@
+            // FIX: esc_html( $settings['woo'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p class="njt-gdpr-woo-accept-row"><label class="njt-gdpr-woo-accept-label"><input style="margin-right: 5px;" type="checkbox" id="njt-gdpr-accept-woo" value="1" />'.esc_html($settings['woo']['des']).'</label></p>';
```

### ⚫ XSS — `src/Policy.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Policy.php
+++ b/src/Policy.php
@@ -91 +91 @@
+            // FIX: esc_html( $settings['accepted_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p>'.esc_html($settings['accepted_text']).'</p>';
```

### ⚫ XSS — `src/PrivacySettingsPage.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PrivacySettingsPage.php
+++ b/src/PrivacySettingsPage.php
@@ -66 +66 @@
+                        // FIX: esc_html( $settings['cookie_des'] )   /* or esc_attr / wp_kses_post depending on context */
                         <td><?php echo esc_html($settings['cookie_des']); ?></td>
```

### ⚫ XSS — `src/PrivacySettingsPage.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PrivacySettingsPage.php
+++ b/src/PrivacySettingsPage.php
@@ -71 +71 @@
+                        // FIX: esc_html( $settings['fb_des'] )   /* or esc_attr / wp_kses_post depending on context */
                         <td><?php echo esc_html($settings['fb_des']); ?></td>
```

### ⚫ XSS — `src/PrivacySettingsPage.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PrivacySettingsPage.php
+++ b/src/PrivacySettingsPage.php
@@ -76 +76 @@
+                        // FIX: esc_html( $settings['gg_des'] )   /* or esc_attr / wp_kses_post depending on context */
                         <td><?php echo esc_html($settings['gg_des']); ?></td>
```

---

```
======================================
Round Summary

Target:          ninja-gdpr-compliance
Version:         2.7.5
Finding:         broken_access_control via unauth-ajax:njt_gdpr_dataaccess
Status:          authz_review
Candidates:      26  FalsePositives(x-verified): 7
Root Cause:      njt_gdpr_dataaccess -> ajaxDataAccess()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
