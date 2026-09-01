# Vulnerability Scan Report — `fullscreen-background` v2.0.8

- Generated: 2026-09-01 23:26:09Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8fa19330c475b29e3de7872d82d31d153f652bac6450349bd0aaf94d4e6477d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-enwb-fb-admin-notices.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:enwb_optin_proceed`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler enwb_optin_proceed() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['enwb-optin-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-enwb-fb-admin-notices.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:enwb_optin_skipped`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler enwb_optin_skipped() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['enwb-optin-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-enwb-fb-admin-notices.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:enwb_optin_proceed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enwb_optin_proceed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-enwb-fb-admin-notices.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:enwb_optin_skipped`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enwb_optin_skipped() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin-framework/framework/class-wp-settings-framework.php:133` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsf_import_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-enwb-fb-admin-notices.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-enwb-fb-admin-notices.php
+++ b/admin/class-enwb-fb-admin-notices.php
@@ -196 +196 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, array(
```

---

```
======================================
Round Summary

Target:          fullscreen-background
Version:         2.0.8
Finding:         broken_access_control via unauth-ajax:enwb_optin_proceed
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      enwb_optin_proceed -> enwb_optin_proceed()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
