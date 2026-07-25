# Vulnerability Scan Report — `chat-help` v3.5.2

- Generated: 2026-07-25 02:39:50Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9cfa366e18298ebb80055befaf701cd453a427cc8c9872e3630e1832587595e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Frontend/Frontend.php:111` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:handle_form_submission`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_form_submission() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['chat_help_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Frontend/Frontend.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_form_submission`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_form_submission() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/ReviewNotice/ReviewNotice.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:chat-help-never-show-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/ReviewNotice/ThemeAtelier_Offer_Banner.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeatelier_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          chat-help
Version:         3.5.2
Finding:         broken_access_control via unauth-ajax:handle_form_submission
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      handle_form_submission -> handle_form_submission()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
