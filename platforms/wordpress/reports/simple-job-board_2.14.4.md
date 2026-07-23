# Vulnerability Scan Report — `simple-job-board` v2.14.4

- Generated: 2026-07-23 09:13:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5afaaab45a5d4ec12a407f330b893d7158e61b9787ab6b44685a3b68b9acab41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-simple-job-board-admin-alerts.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_sjb_template_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_sjb_template_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-simple-job-board-extensions-package.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:validate_request_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax validate_request_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-job-board-ajax.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:process_applicant_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_applicant_form() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jobpost_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-job-board-ajax.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fetch_quick_job`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler fetch_quick_job() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-job-board-ajax.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:process_applicant_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_applicant_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-job-board
Version:         2.14.4
Finding:         broken_access_control via authed-ajax:dismiss_sjb_template_notice
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_sjb_template_notice -> dismiss_sjb_template_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
