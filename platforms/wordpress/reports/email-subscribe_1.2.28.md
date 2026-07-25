# Vulnerability Scan Report — `email-subscribe` v1.2.28

- Generated: 2026-07-25 02:25:05Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `c61be1cea8056f74d955c69f82c57143e33ac72bd9e9bed475d032520bb1d81d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-email-subscription.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:store_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler store_email_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['newsletter-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-email-subscription.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:i13_es_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax i13_es_dismiss_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-email-subscription.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:i13_es_dismiss_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax i13_es_dismiss_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-email-subscription.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:i13_es_dismiss_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax i13_es_dismiss_onboarding() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-email-subscription.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:store_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax store_email_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `wp-email-subscription.php:3965` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wp-email-subscription.php
+++ b/wp-email-subscription.php
@@ -3965 +3965 @@
+// FIX: wp_http_validate_url( $dc ) + host allowlist before the request
 wp_remote_post("https://{$dc}.api.mailchimp.com/3.0/lists/{$list_id}/members", array(
```

---

```
======================================
Round Summary

Target:          email-subscribe
Version:         1.2.28
Finding:         broken_access_control via unauth-ajax:store_email
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      store_email -> store_email_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
