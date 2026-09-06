# Vulnerability Scan Report — `ultimate-addons-for-contact-form-7` v3.5.49

- Generated: 2026-09-06 22:38:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ee104d9a2a712d317bbc3c105e9d837ec4267992970f2c1fbd1073a4dc87920`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 5 |
| 🟣 authz_review | 5 |

> Knowledge base has 39 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `addons/pre-populate-field/pre-populate-field.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uacf7_ajax_pre_populate_redirect`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler uacf7_ajax_pre_populate_redirect() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uacf7-pre-populate'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/submission-id/ultimate-submission-id.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uacf7_update_submission_id`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler uacf7_update_submission_id() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uacf7-submission-id-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:401` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_review_notice_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax uacf7_review_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_dismiss_booking_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax uacf7_dismiss_booking_pro_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1484` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_set_modal_shown`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax uacf7_set_modal_shown() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions.php:1688` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=uacf7_form_opt, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ultimate-addons-for-contact-form-7
Version:         3.5.49
Finding:         broken_access_control via unauth-ajax:uacf7_ajax_pre_populate_redirect
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      uacf7_ajax_pre_populate_redirect -> uacf7_ajax_pre_populate_redirect()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
