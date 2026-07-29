# Vulnerability Scan Report — `wp-search-insights` v2.1

- Generated: 2026-07-29 03:56:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c73fbe7eecb6da64b8673661e0d6a6a7a5a2e8dd2813ed76fe7954c6ef1db4a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-admin.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsi_save_filter_preference`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_save_filter_preference() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-review.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsi_dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-search.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpsi_process_search`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_ajax_search() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `shepherd/tour.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsi_cancel_tour`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cancel_tour_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-search-insights
Version:         2.1
Finding:         broken_access_control via authed-ajax:wpsi_save_filter_preference
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsi_save_filter_preference -> ajax_save_filter_preference()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
