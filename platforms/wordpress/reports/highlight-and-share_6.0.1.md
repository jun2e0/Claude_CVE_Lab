# Vulnerability Scan Report — `highlight-and-share` v6.0.1

- Generated: 2026-08-23 03:00:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8b1dd2ebb319698b1ec5e9550d22b4727f3d0b8ace91254a624b884e70ddb7cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `php/Emails.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:has_email_form_submission`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_send_has_email() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['has_share_email'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `php/Emails.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:has_email_social_modal`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_display_has_email_social_modal() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['has_share_email'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `php/Emails.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in ajax_send_has_email, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `php/Emails.php:329` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in ajax_send_has_email, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          highlight-and-share
Version:         6.0.1
Finding:         broken_access_control via unauth-ajax:has_email_form_submission
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      has_email_form_submission -> ajax_send_has_email()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
