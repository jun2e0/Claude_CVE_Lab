# Vulnerability Scan Report — `gdpr-framework` v2.4.0

- Generated: 2026-07-25 15:32:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe75fb726e5c1682424767222ca887aa4fb3dd147619986c9e4586a00dc5f5b0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `gdpr-helper-functions.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdpr_add_consent_accept_cookies`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler gdpr_add_consent_accept_cookies() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gdpr_consent_cookie'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gdpr-helper-functions.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdpr_add_consent_deny_cookies`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler gdpr_add_consent_deny_cookies() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gdpr_consent_cookie'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gdpr-helper-functions.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_add_consent_accept_cookies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gdpr_add_consent_accept_cookies() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gdpr-helper-functions.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_add_consent_deny_cookies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gdpr_add_consent_deny_cookies() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Components/PrivacyToolsPage/PrivacyToolsPageController.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:donot_sell_save_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax donot_sell_save_post() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gdpr-framework
Version:         2.4.0
Finding:         broken_access_control via unauth-ajax:gdpr_add_consent_accept_cookies
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      gdpr_add_consent_accept_cookies -> gdpr_add_consent_accept_cookies()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
