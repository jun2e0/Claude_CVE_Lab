# Vulnerability Scan Report — `seers-cookie-consent-banner-privacy-policy` v9.4.2

- Generated: 2026-07-25 02:42:27Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4c21c233c73decbbea144cc284ddc124e78b1cf8bbe39eacf4bd968558db64e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `seers-cookie-consent-banner-privacy-policy.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:savecookie`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_cookie() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['seers-cooksave-call'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seers-cookie-consent-banner-privacy-policy.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:login_api`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler user_login() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['seers-login-call'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seers-cookie-consent-banner-privacy-policy.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:savecookie`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_cookie() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seers-cookie-consent-banner-privacy-policy.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:login_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax user_login() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `pages/Account/Account.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/Account/Account.php
+++ b/pages/Account/Account.php
@@ -124 +124 @@
+                                                    // FIX: esc_html( $_POST['SCCBPP_cookie_consent_already_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     value="<?php echo ((!empty($_POST['SCCBPP_cookie_consent_already_id'])) ? filter_var($_POST['SCCBPP_cookie_consent_already_id'], FILTER_SANITIZE_STRING, FILTER_FLAG_STRIP_LOW) : esc_html__(get_option('SCCBPP_cookie_consent_id') )); ?>" />
```

### ⚫ XSS — `templates/admin.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin.php
+++ b/templates/admin.php
@@ -416 +416 @@
+                                                    // FIX: esc_html( $_POST['SCCBPP_cookie_consent_already_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     value="<?php echo ((!empty($_POST['SCCBPP_cookie_consent_already_id'])) ? filter_var($_POST['SCCBPP_cookie_consent_already_id'], FILTER_SANITIZE_STRING, FILTER_FLAG_STRIP_LOW) : esc_html__(get_option('SCCBPP_cookie_consent_id') )); ?>" />
```

---

```
======================================
Round Summary

Target:          seers-cookie-consent-banner-privacy-policy
Version:         9.4.2
Finding:         broken_access_control via unauth-ajax:savecookie
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      savecookie -> save_cookie()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
