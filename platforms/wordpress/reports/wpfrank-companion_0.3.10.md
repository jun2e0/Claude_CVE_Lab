# Vulnerability Scan Report — `wpfrank-companion` v0.3.10

- Generated: 2026-09-30 10:40:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ecc8c0a14343c574c50771dda7f1c9dbb6fa0c261ff46d1c52faf54442a6826`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 5 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/homerix/ajax/booking-handler.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:submit_booking`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler homerix_handle_booking_submission() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['homerix_booking_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/homerix/ajax/booking-handler.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:submit_booking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax homerix_handle_booking_submission() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/homerix/ajax/find-technician-handler.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_technicians`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler homerix_get_technicians_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/homerix/ajax/find-technician-handler.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_technician_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler homerix_get_technician_profile_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/homerix/ajax/services-handler.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_services`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler homerix_get_services_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/homerix/integrations/newsletter.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_subscription is [PUBLIC | HIGH] with guard=homerix_newsletter_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpfrank-companion
Version:         0.3.10
Finding:         broken_access_control via unauth-ajax:submit_booking
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      submit_booking -> homerix_handle_booking_submission()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
