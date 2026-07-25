# Vulnerability Scan Report — `wc-blacklist-manager` v2.2.9

- Generated: 2026-07-25 05:12:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `080233c7757351d80ed17798cf4c0a196dd1b7396a000a7edea45c8ab77b8dd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/actions/verifications-email.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:verify_email_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler verify_email_code() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['email_verification_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/actions/verifications-email.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_email_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_email_code() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/actions/verifications-phone.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:verify_phone_code`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler verify_phone_code() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['phone_verification_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/backend/actions/verifications-phone.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_phone_code`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_phone_code() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `inc/backend/helpers/device-identity.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/backend/helpers/device-identity.php
+++ b/inc/backend/helpers/device-identity.php
@@ -280 +280 @@
+			// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 			$raw_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wc-blacklist-manager
Version:         2.2.9
Finding:         broken_access_control via unauth-ajax:verify_email_code
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      verify_email_code -> verify_email_code()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
